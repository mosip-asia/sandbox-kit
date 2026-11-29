"""Derive key/relationship semantics from pinned DDL; never run source SQL."""
import json
import re
from build_reference_schema_contracts import IDENTIFIER, strip_comments, split_fields


def columns(raw):
    names = [x.strip().lower() for x in raw.split(',')]
    if not names or any(not re.fullmatch(IDENTIFIER, x) for x in names) or len(set(names)) != len(names):
        raise ValueError('Explicit distinct source constraint columns required')
    return names


def declaration(text, table, inline=None):
    text = re.sub(r'^CONSTRAINT\s+(?:"[^"]+"|' + IDENTIFIER + r')\s+', '', text.strip(), flags=re.I)
    match = re.fullmatch(r'(PRIMARY\s+KEY|UNIQUE)\s*\(([^)]+)\)\s*', text, re.I)
    foreign = re.fullmatch(r'FOREIGN\s+KEY\s*\(([^)]+)\)\s+REFERENCES\s+(' + IDENTIFIER + r'(?:\.' + IDENTIFIER + r')?)\s*\(([^)]+)\)(.*)', text, re.I | re.S)
    result = {'kind': None, 'columns': None, 'references': None, 'on_update': 'a', 'on_delete': 'a',
              'match': 's', 'nulls_not_distinct': False, 'deferrable': False, 'initially_deferred': False, 'validated': True}
    if match:
        result.update(kind='p' if match[1].upper().startswith('PRIMARY') else 'u', columns=columns(match[2]))
    elif foreign:
        names, reference, keys, tail = foreign.groups(); reference = reference.lower()
        if '.' not in reference: reference = table.split('.')[0] + '.' + reference
        result.update(kind='f', columns=columns(names), references={'table': reference, 'columns': columns(keys)})
        if len(result['columns']) != len(result['references']['columns']): raise ValueError('Foreign key arity differs')
        actions = {'NO ACTION': 'a', 'RESTRICT': 'r', 'CASCADE': 'c', 'SET NULL': 'n', 'SET DEFAULT': 'd'}
        for operation in ('UPDATE', 'DELETE'):
            pattern = r'\bON\s+' + operation + r'\s+(NO\s+ACTION|RESTRICT|CASCADE|SET\s+NULL|SET\s+DEFAULT)\b'
            matches = list(re.finditer(pattern, tail, re.I))
            if len(matches) > 1: raise ValueError('Duplicate FK action')
            if matches: result['on_' + operation.lower()] = actions[re.sub(r'\s+', ' ', matches[0][1].upper())]
            tail = re.sub(pattern, '', tail, flags=re.I)
        match_type = re.search(r'\bMATCH\s+(SIMPLE|FULL|PARTIAL)\b', tail, re.I)
        if match_type: result['match'] = {'SIMPLE': 's', 'FULL': 'f', 'PARTIAL': 'p'}[match_type[1].upper()]
        tail = re.sub(r'\bMATCH\s+(SIMPLE|FULL|PARTIAL)\b', '', tail, flags=re.I)
        result['deferrable'] = bool(re.search(r'(?<!NOT )\bDEFERRABLE\b', tail, re.I))
        result['initially_deferred'] = bool(re.search(r'\bINITIALLY\s+DEFERRED\b', tail, re.I))
        result['validated'] = not bool(re.search(r'\bNOT\s+VALID\b', tail, re.I))
        tail = re.sub(r'\b(?:NOT\s+)?DEFERRABLE\b|\bINITIALLY\s+(?:IMMEDIATE|DEFERRED)\b|\bNOT\s+VALID\b', '', tail, flags=re.I)
        if tail.strip(): raise ValueError('Unreviewed foreign-key suffix: ' + tail)
    else:
        raise ValueError('Unreviewed source constraint: ' + text)
    return result


def derive_constraints(texts, tables):
    result = {name: [] for name in tables}
    for text in texts:
        clean = strip_comments(text)
        for match in re.finditer(r'\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(' + IDENTIFIER + r'\.' + IDENTIFIER + r')\s*\(', clean, re.I):
            table = match[1].lower(); start = match.end(); i = start; depth = 1; quote = None
            while i < len(clean) and depth:
                c = clean[i]
                if quote:
                    if c == quote:
                        if i + 1 < len(clean) and clean[i+1] == quote: i += 2; continue
                        quote = None
                elif c in "'\"": quote = c
                elif c == '(': depth += 1
                elif c == ')': depth -= 1
                i += 1
            if depth or quote: raise ValueError('Unterminated source table')
            for field in split_fields(clean[start:i-1]):
                if re.match(r'^(?:CONSTRAINT|PRIMARY|FOREIGN|UNIQUE|CHECK)\b', field, re.I):
                    if re.match(r'^(?:CONSTRAINT\s+(?:"[^"]+"|' + IDENTIFIER + r')\s+)?CHECK\b', field, re.I): continue
                    result[table].append(declaration(field, table))
                else:
                    # Inline NOT NULL is collected by the column contract. Inline
                    # key declarations are projected to the same catalog shape.
                    column = re.match('(' + IDENTIFIER + r')\s+', field, re.I)[1].lower()
                    tail = re.sub(r"'(?:''|[^'])*'", "''", field)
                    keys = re.findall(r'\b(PRIMARY\s+KEY|UNIQUE)\b', tail, re.I)
                    if re.search(r'\bREFERENCES\b|\bCHECK\s*\(', tail, re.I):
                        raise ValueError('Inline FK/check requires explicit derivation support')
                    for key in keys: result[table].append(declaration(key + '(' + column + ')', table))
        for match in re.finditer(r'\bALTER\s+TABLE\s+(?:ONLY\s+)?(' + IDENTIFIER + r'(?:\.' + IDENTIFIER + r')?)\s+ADD\s+(CONSTRAINT\b[^;]+|FOREIGN\s+KEY\b[^;]+);', clean, re.I | re.S):
            table = match[1].lower()
            if table not in result: raise ValueError('Constraint references unknown source table: ' + table)
            result[table].append(declaration(match[2], table))
        if re.search(r'\bDROP\s+CONSTRAINT\b', clean, re.I): raise ValueError('Constraint removal requires explicit derivation support')
    for name, rows in result.items():
        allowed = {c['name'] for c in tables[name]}
        if any(not set(row['columns']).issubset(allowed) for row in rows): raise ValueError('Constraint references unknown source column')
        rows.sort(key=lambda row: json.dumps(row, sort_keys=True))
    return result


def derive_checks(texts, tables):
    """The locked closure contains one literal-membership CHECK. Reject new forms."""
    result = {name: [] for name in tables}
    for text in texts:
        clean = strip_comments(text)
        if re.search(r'\bALTER\s+TABLE\b[^;]+\bCHECK\s*\(', clean, re.I):
            raise ValueError('ALTER CHECK requires explicit derivation support')
        starts = list(re.finditer(r'\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(' + IDENTIFIER + r'\.' + IDENTIFIER + r')\s*\(', clean, re.I))
        found = 0
        for index, match in enumerate(starts):
            segment = clean[match.end():starts[index+1].start() if index+1<len(starts) else len(clean)]
            checks = list(re.finditer(r"\bCHECK\s*\(\s*(" + IDENTIFIER + r")\s+IN\s*\((\s*'(?:''|[^'])*'(?:\s*,\s*'(?:''|[^'])*')*)\s*\)\s*\)", segment, re.I))
            found += len(checks)
            for check in checks:
                values = [s[1:-1].replace("''", "'") for s in re.findall(r"'(?:''|[^'])*'", check[2])]
                if not values or len(set(values)) != len(values) or any(not re.fullmatch('[A-Za-z0-9 _-]+', v) for v in values):
                    raise ValueError('Explicit bounded text CHECK members required')
                if check[1].lower() not in {c['name'] for c in tables[match[1].lower()]}:
                    raise ValueError('CHECK references unknown column')
                result[match[1].lower()].append({'column':check[1].lower(),'values':sorted(values),'validated':True,'no_inherit':False})
        if found != len(re.findall(r'\bCHECK\s*\(', clean, re.I)):
            raise ValueError('New CHECK syntax requires independent derivation support')
    return result
