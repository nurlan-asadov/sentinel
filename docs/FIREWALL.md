# Optional containment — reviewed manual fallback

Sentinel does not modify firewall rules. Native containment was deliberately kept as a documented manual operation in this version because privileged changes and policy ownership require review. Never block a destination solely because its periodic connections, hosting provider, or signature status seems unusual.

Confirm the exact remote IP and executable with independent evidence. Preview a single narrow rule, review it, and explicitly decide whether to execute it in an elevated PowerShell session. The example uses a **documentation address**, not a live malicious endpoint. Replace it and the program path with the reviewed target. Use a local application path; do not execute that application.

```powershell
# Read and review these values first. No command disables the firewall.
$targetIp = '203.0.113.25'
$targetProgram = 'C:\Reviewed\suspect.exe'
$ruleName = 'Sentinel-Manual-' + [guid]::NewGuid().ToString()

# Preview the intended change without applying it:
New-NetFirewallRule -Name $ruleName -DisplayName $ruleName -Group 'Sentinel Manual Review' -Direction Outbound -Action Block -RemoteAddress $targetIp -Program $targetProgram -Profile Any -WhatIf

# ONLY after explicitly approving that exact scope, run this separately:
New-NetFirewallRule -Name $ruleName -DisplayName $ruleName -Group 'Sentinel Manual Review' -Direction Outbound -Action Block -RemoteAddress $targetIp -Program $targetProgram -Profile Any -Confirm
```

Keep both IP and program restrictions whenever possible. For IP-only containment remove `-Program` only after reviewing that broader scope. Do not enter CIDR ranges, wildcards, `Any` remote addresses or broad automatic rule sets. Existing group policy can affect enforcement.

Review current manually created rules and their address/application filters:

```powershell
$rules = Get-NetFirewallRule -Group 'Sentinel Manual Review'
$rules | Format-Table Name, DisplayName, Enabled, Direction, Action
$rules | Get-NetFirewallAddressFilter
$rules | Get-NetFirewallApplicationFilter
```

Remove a single **reviewed** rule by its exact name; verify its group before removal:

```powershell
$exactRuleName = 'PASTE-EXACT-RULE-NAME-HERE'
$rule = Get-NetFirewallRule -Name $exactRuleName -ErrorAction Stop
if ($rule.Group -ne 'Sentinel Manual Review') { throw 'Wrong rule group' }
$rule | Remove-NetFirewallRule -Confirm
```

Save the commands, exact rule name, approval context and results in your incident notes. These external manual actions are not in Sentinel's audit log. Sentinel's audit covers local alert review, suppression and Defender scan requests. Windows Firewall has its own management/security logs depending on local audit policy. Never disable Firewall or Defender as part of this procedure.
