param([string]$Exe)
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
$p = Start-Process -FilePath $Exe -PassThru
try {
    $root = [System.Windows.Automation.AutomationElement]::RootElement
    $cond = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ProcessIdProperty, $p.Id)
    $win = $null
    for ($i = 0; $i -lt 60 -and -not $win; $i++) { Start-Sleep -Milliseconds 250; $win = $root.FindFirst([System.Windows.Automation.TreeScope]::Children, $cond) }
    if (-not $win) { throw "window not found" }
    "WINDOW: '$($win.Current.Name)'"
    $all = $win.FindAll([System.Windows.Automation.TreeScope]::Descendants, [System.Windows.Automation.Condition]::TrueCondition)
    $i = 0
    foreach ($e in $all) {
        $c = $e.Current
        $pats = ($e.GetSupportedPatterns() | ForEach-Object { $_.ProgrammaticName -replace 'PatternIdentifiers.Pattern','' }) -join ','
        "{0,2} {1,-12} name='{2}' aid='{3}' class='{4}' patterns={5}" -f $i, $c.ControlType.ProgrammaticName.Replace('ControlType.',''), $c.Name, $c.AutomationId, $c.ClassName, $pats
        $i++
    }
} finally { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
