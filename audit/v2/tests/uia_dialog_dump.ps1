param([string]$Exe)
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
$AE = [System.Windows.Automation.AutomationElement]; $Scope = [System.Windows.Automation.TreeScope]
$p = Start-Process -FilePath $Exe -PassThru
try {
    $byPid = New-Object System.Windows.Automation.PropertyCondition($AE::ProcessIdProperty, $p.Id)
    $win = $null
    for ($i = 0; $i -lt 80 -and -not $win; $i++) { Start-Sleep -Milliseconds 250; $win = $AE::RootElement.FindFirst($Scope::Children, $byPid) }
    for ($i = 0; $i -lt 40 -and @($win.FindAll($Scope::Descendants, [System.Windows.Automation.Condition]::TrueCondition)).Count -lt 18; $i++) { Start-Sleep -Milliseconds 250 }
    $btn = @($win.FindAll($Scope::Descendants, [System.Windows.Automation.Condition]::TrueCondition)) | Where-Object { $_.Current.ClassName -eq 'QPushButton' -and $_.Current.Name -like 'Browse*' -and $_.Current.Name -ne 'Browse?' } | Select-Object -First 1
    $ps = [powershell]::Create().AddScript({ param($e) $e.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke() }).AddArgument($btn); [void]$ps.BeginInvoke()
    Start-Sleep -Seconds 3
    "Top-level windows of pid $($p.Id):"
    $AE::RootElement.FindAll($Scope::Children, $byPid) | ForEach-Object { "  '$($_.Current.Name)' class=$($_.Current.ClassName)" }
    $dlg = $AE::RootElement.FindAll($Scope::Children, $byPid) | Where-Object { $_.Current.ClassName -eq '#32770' } | Select-Object -First 1
    if (-not $dlg) { $dlg = $win.FindAll($Scope::Children, [System.Windows.Automation.Condition]::TrueCondition) | Where-Object { $_.Current.ClassName -eq '#32770' } | Select-Object -First 1 }
    "dialog: '$($dlg.Current.Name)'"
    $dlg.FindAll($Scope::Descendants, [System.Windows.Automation.Condition]::TrueCondition) | Where-Object { $_.Current.ControlType.ProgrammaticName -match 'Edit|ComboBox|Button' } | ForEach-Object {
        "  {0,-20} name='{1}' aid='{2}' class='{3}'" -f $_.Current.ControlType.ProgrammaticName, $_.Current.Name, $_.Current.AutomationId, $_.Current.ClassName }
} finally { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
