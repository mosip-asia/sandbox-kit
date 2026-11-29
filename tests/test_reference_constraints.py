"""Key contracts preserve source semantics and reject ambiguous new syntax."""
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/implementation'))
from build_reference_schema_contracts import parse_tables
from build_reference_constraints import derive_constraints, derive_checks


class Constraints(unittest.TestCase):
    def test_composite_relationship_actions_and_inline_keys(self):
        text = '''CREATE TABLE demo.parent(a integer, b integer, CONSTRAINT pk PRIMARY KEY(a,b));
CREATE TABLE demo.child(id bigint PRIMARY KEY, a integer, b integer, code text UNIQUE);
ALTER TABLE demo.child ADD CONSTRAINT relation FOREIGN KEY(a,b) REFERENCES demo.parent(a,b)
ON UPDATE CASCADE ON DELETE RESTRICT MATCH FULL DEFERRABLE INITIALLY DEFERRED NOT VALID;'''
        result = derive_constraints([text], parse_tables(text))
        foreign = next(r for r in result['demo.child'] if r['kind']=='f')
        self.assertEqual(foreign['columns'], ['a', 'b'])
        self.assertEqual(foreign['references'], {'table':'demo.parent','columns':['a','b']})
        self.assertEqual((foreign['on_update'],foreign['on_delete'],foreign['match']), ('c','r','f'))
        self.assertTrue(foreign['deferrable']); self.assertTrue(foreign['initially_deferred'])
        self.assertFalse(foreign['validated'])
        self.assertEqual(sorted(r['kind'] for r in result['demo.child']), ['f','p','u'])

    def test_unknown_qualifiers_and_hidden_mutations_are_rejected(self):
        base = 'CREATE TABLE demo.parent(id integer PRIMARY KEY); CREATE TABLE demo.child(id integer);'
        for tail in ['ALTER TABLE demo.child ADD CONSTRAINT f FOREIGN KEY(id) REFERENCES demo.parent(id) SOMETHING NEW;',
                     'ALTER TABLE demo.child DROP CONSTRAINT missing;',
                     'ALTER TABLE unknown ADD CONSTRAINT p UNIQUE(id);',
                     'ALTER TABLE demo.child ADD CONSTRAINT p UNIQUE(missing);']:
            with self.subTest(tail=tail), self.assertRaises(ValueError):
                derive_constraints([base, tail], parse_tables(base))

    def test_literal_check_derivation_rejects_new_or_ambiguous_expressions(self):
        text = "CREATE TABLE demo.sample(id text, flag text, CHECK(flag IN ('YES','NO')));"
        self.assertEqual(derive_checks([text], parse_tables(text))['demo.sample'],
                         [{'column':'flag','values':['NO','YES'],'validated':True,'no_inherit':False}])
        for changed in [text.replace("flag IN ('YES','NO')", "id IS NOT NULL"),
                        text.replace("'YES','NO'", "'YES','YES'"),
                        text.replace("'YES'", "'a(b)'"),
                        text.replace("flag IN", "missing IN")]:
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                derive_checks([changed], parse_tables(changed))

    def test_check_constraints_are_explicitly_outside_this_projection(self):
        text = "CREATE TABLE demo.sample(id text PRIMARY KEY, flag text, CHECK(flag IN ('YES','NO')));"
        self.assertEqual(len(derive_constraints([text], parse_tables(text))['demo.sample']), 1)


if __name__ == '__main__': unittest.main()
