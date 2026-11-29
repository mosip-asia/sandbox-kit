# The one command a workflow role may use to manage personal VPN peers on the gateway. The program is scripts/operations/vpn_gateway_peers.py, so there is one source.
# Its single parameter is base64, so nothing a caller sends can add a command; the program validates the decoded request again.
resource "aws_ssm_document" "vpn_peers" {
  name            = "SandboxKit-VpnPeers"
  document_type   = "Command"
  document_format = "JSON"
  content = jsonencode({
    schemaVersion = "2.2"
    description   = "Register, replace, revoke or list personal WireGuard peers (public keys only)."
    parameters = {
      # The service refuses a pattern with a repeat count above 1000, so the length bound is maxChars.
      Request = { type = "String", allowedPattern = "^[A-Za-z0-9+/=]+$", maxChars = 4000, description = "Base64 JSON request" }
    }
    mainSteps = [{
      action = "aws:runShellScript", name = "vpnPeers"
      inputs = { runCommand = concat(
        ["set -eu", "umask 077", "cat > /usr/local/sbin/kit-vpn-peers.new <<'KIT_VPN_PROGRAM'"],
        split("\n", file("${path.module}/../../../scripts/operations/vpn_gateway_peers.py")),
        ["KIT_VPN_PROGRAM", "chmod 700 /usr/local/sbin/kit-vpn-peers.new", "mv /usr/local/sbin/kit-vpn-peers.new /usr/local/sbin/kit-vpn-peers",
        "/usr/local/sbin/kit-vpn-peers handle '{{ Request }}'"]
      ) }
    }]
  })
  tags = { KitSharedBase = var.shared_base_id }
}
