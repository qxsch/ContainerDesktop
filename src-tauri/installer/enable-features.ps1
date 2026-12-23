# WSL 2 uses Virtual Machine Platform; cdsbx uses Windows Hypervisor Platform.
$ErrorActionPreference = 'Stop'
$restart = $false
$missing = @()
foreach ($feature in 'VirtualMachinePlatform', 'HypervisorPlatform') {
  $state = (Get-WindowsOptionalFeature -Online -FeatureName $feature).State
  switch ($state) {
    'Enabled'        { }
    'EnablePending'  { $restart = $true }
    'DisablePending' { throw "Restart Windows to finish disabling $feature, then retry setup." }
    default          { $missing += $feature }
  }
}

if ($missing.Count) {
  $result = Enable-WindowsOptionalFeature -Online -FeatureName $missing -All -NoRestart
  if ($result.RestartNeeded) { $restart = $true }
  foreach ($feature in $missing) {
    $state = (Get-WindowsOptionalFeature -Online -FeatureName $feature).State
    if ($state -eq 'EnablePending') { $restart = $true }
    elseif ($state -ne 'Enabled') { throw "$feature is $state after enablement." }
  }
}
if ($restart) { exit 3010 }
exit 0
