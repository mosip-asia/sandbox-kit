# An environment that manages its DNS records (sandbox-kit.config.json: environments.<id>.dns_records, dns.hosted_zone_id)
# may change only the names listed for it by modules/kit-environments (dns_names), as A records, in that one hosted zone.
# Route 53 compares normalized names, in which the wildcard label is written \052.
locals {
  dns_zone_id = try(module.kit.dns.hosted_zone_id, null)
  dns_statements = { for id in var.environment_ids : id => [for statement in [
    {
      Sid      = "ReadDnsZone", Effect = "Allow"
      Action   = ["route53:GetHostedZone", "route53:ListResourceRecordSets"]
      Resource = "arn:aws:route53:::hostedzone/${coalesce(local.dns_zone_id, "unset")}"
    },
    {
      # Certificate issuance finds its hosted zone by name; Route 53 offers no resource-level scope for listing.
      Sid = "FindDnsZone", Effect = "Allow", Action = ["route53:ListHostedZones", "route53:ListHostedZonesByName"], Resource = "*"
    },
    {
      Sid = "ReadDnsChange", Effect = "Allow", Action = "route53:GetChange", Resource = "arn:aws:route53:::change/*"
    },
    {
      Sid      = "ManageOwnDnsRecords", Effect = "Allow"
      Action   = "route53:ChangeResourceRecordSets"
      Resource = "arn:aws:route53:::hostedzone/${coalesce(local.dns_zone_id, "unset")}"
      Condition = { "ForAllValues:StringEquals" = {
        "route53:ChangeResourceRecordSetsNormalizedRecordNames" = [for name in try(module.kit.environments[id].dns_names, []) : startswith(name, "*.") ? "\\052.${substr(name, 2, -1)}" : name]
        "route53:ChangeResourceRecordSetsRecordTypes"           = ["A"]
        "route53:ChangeResourceRecordSetsActions"               = ["CREATE", "UPSERT", "DELETE"]
      } }
    },
    {
      # DNS-01 validation for the environment's own wildcard certificate: TXT records at the challenge name of each
      # wildcard base domain, and nothing else.
      Sid      = "ManageOwnAcmeChallenge", Effect = "Allow"
      Action   = "route53:ChangeResourceRecordSets"
      Resource = "arn:aws:route53:::hostedzone/${coalesce(local.dns_zone_id, "unset")}"
      Condition = { "ForAllValues:StringEquals" = {
        "route53:ChangeResourceRecordSetsNormalizedRecordNames" = [for name in try(module.kit.environments[id].dns_names, []) : "_acme-challenge.${substr(name, 2, -1)}" if startswith(name, "*.")]
        "route53:ChangeResourceRecordSetsRecordTypes"           = ["TXT"]
        "route53:ChangeResourceRecordSetsActions"               = ["UPSERT", "DELETE"]
      } }
    }
  ] : statement if try(module.kit.environments[id].dns_records, false) && local.dns_zone_id != null] }
}
