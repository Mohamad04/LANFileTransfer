param([string]$Exe, [string]$Ip, [int]$Port, [string]$File, [int]$WaitSeconds = 40)
# Drives the packaged sender through Windows UI Automation exactly as a user would.
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Windows.Forms
$AE = [System.Windows.Automation.AutomationElement]
$Scope = [System.Windows.Automation.TreeScope]
function All($el) { $el.FindAll($Scope::Descendants, [System.Windows.Automation.Condition]::TrueCondition) }
function SetVal($el, $v) { $el.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).SetValue($v) }
function InvokeAsync($el) {
    $ps = [powershell]::Create().AddScript({ param($e) $e.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke() }).AddArgument($el)
    [void]$ps.BeginInvoke()
}
$p = Start-Process -FilePath $Exe -PassThru
$result = [ordered]@{ pid = $p.Id }
try {
    $byPid = New-Object System.Windows.Automation.PropertyCondition($AE::ProcessIdProperty, $p.Id)
    $win = $null
    for ($i = 0; $i -lt 80 -and -not $win; $i++) { Start-Sleep -Milliseconds 250; $win = $AE::RootElement.FindFirst($Scope::Children, $byPid) }
    if (-not $win) { throw "sender window not found" }
    for ($i = 0; $i -lt 40 -and @(All $win).Count -lt 18; $i++) { Start-Sleep -Milliseconds 250 }
    $els = @(All $win)
    $edits = @($els | Where-Object { $_.Current.ClassName -eq 'QLineEdit' })
    $buttons = @{}; $els | Where-Object { $_.Current.ClassName -eq 'QPushButton' } | ForEach-Object { $buttons[$_.Current.Name] = $_ }
    $labels = @($els | Where-Object { $_.Current.ClassName -eq 'QLabel' })
    # $c keeps the original index semantics used below
    $c = @{ 2 = $edits[0]; 4 = $edits[1]; 6 = $edits[2]; 10 = $edits[3]; 11 = ($buttons.Values | Where-Object { $_.Current.Name -like 'Browse*' } | Select-Object -First 1); 13 = $buttons['Send file'];
            15 = ($labels | Where-Object { $_.Current.Name -eq 'Ready' } | Select-Object -First 1);
            12 = ($els | Where-Object { $_.Current.ClassName -eq 'QProgressBar' } | Select-Object -First 1);
            17 = ($els | Where-Object { $_.Current.ClassName -eq 'QPlainTextEdit' } | Select-Object -First 1) }
    $result.controls_found = (($c.Values | Where-Object { $_ }) | Measure-Object).Count
    $result.step = 'main-fields'
    $combo0 = $els | Where-Object { $_.Current.ClassName -eq 'QComboBox' } | Select-Object -First 1; $combo0.SetFocus(); Start-Sleep -Milliseconds 300; [System.Windows.Forms.SendKeys]::SendWait('{DOWN}'); Start-Sleep -Milliseconds 500; $result.mode = $combo0.Current.Name + ' | ' + ((All $win | Where-Object { $_.Current.ClassName -eq 'QComboBox' } | Select-Object -First 1).GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).Current.Value); $result.identity_enabled = $c[6].Current.IsEnabled; $result.send_enabled_before_ack = $c[13].Current.IsEnabled
    SetVal $c[2] $Ip; SetVal $c[4] "$Port"
    # File selection through the real (native) file dialog
    InvokeAsync $c[11]
    $dlg = $null
    for ($i = 0; $i -lt 60 -and -not $dlg; $i++) {
        Start-Sleep -Milliseconds 250
        $dlg = $win.FindAll($Scope::Children, [System.Windows.Automation.Condition]::TrueCondition) | Where-Object { $_.Current.ClassName -eq '#32770' } | Select-Object -First 1
    }
    if (-not $dlg) { throw "file dialog not found" }
    $result.step = 'dialog-name-box'
    if (-not ('W32' -as [type])) {
        Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices; using System.Text;
public static class W32 {
  [DllImport("user32.dll")] public static extern IntPtr GetDlgItem(IntPtr h, int id);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr FindWindowEx(IntPtr p, IntPtr a, string c, string w);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr SendMessage(IntPtr h, int m, IntPtr w, string l);
  [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h, int m, IntPtr w, IntPtr l);
}
'@
    }
    Start-Sleep -Milliseconds 800
    $hDlg = [IntPtr]$dlg.Current.NativeWindowHandle
    $combo = [W32]::GetDlgItem($hDlg, 1148)
    $edit = [W32]::FindWindowEx([W32]::FindWindowEx($combo, [IntPtr]::Zero, 'ComboBox', $null), [IntPtr]::Zero, 'Edit', $null)
    if ($edit -eq [IntPtr]::Zero) { $edit = [W32]::FindWindowEx($combo, [IntPtr]::Zero, 'Edit', $null) }
    if ($edit -eq [IntPtr]::Zero) { throw "file-name edit not found (combo=$combo)" }
    [void][W32]::SendMessage($edit, 0x000C, [IntPtr]::Zero, $File)          # WM_SETTEXT
    Start-Sleep -Milliseconds 300
    [void][W32]::PostMessage([W32]::GetDlgItem($hDlg, 1), 0x00F5, [IntPtr]::Zero, [IntPtr]::Zero)  # BM_CLICK on IDOK
    for ($i = 0; $i -lt 40; $i++) { Start-Sleep -Milliseconds 250; if ($c[10].Current.Name -ne '' -or ($c[10].GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).Current.Value)) { break } }
    $result.path_field = $c[10].GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).Current.Value
    $ack = All $win | Where-Object { $_.Current.ClassName -eq 'QCheckBox' } | Select-Object -First 1; $result.send_enabled_after_file_no_ack = $c[13].Current.IsEnabled; $ack.GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern).Toggle(); Start-Sleep -Milliseconds 300; $result.send_enabled_after_ack = $c[13].Current.IsEnabled
    $before = @(Get-NetTCPConnection -OwningProcess $p.Id -ErrorAction SilentlyContinue).Count
    InvokeAsync $c[13]   # Send file
    $conns = @{}
    $deadline = (Get-Date).AddSeconds($WaitSeconds)
    while ((Get-Date) -lt $deadline) {
        Get-NetTCPConnection -OwningProcess $p.Id -ErrorAction SilentlyContinue | ForEach-Object { $conns["$($_.LocalPort)->$($_.RemoteAddress):$($_.RemotePort)"] = $_.State.ToString() }
        $status = $c[15].Current.Name
        if ($status -match 'Submitted|Raw TCP|failed|Cancel|Enter |Choose|Acknowledge') { break }
        Start-Sleep -Milliseconds 100
    }
    Start-Sleep -Milliseconds 300
    $result.tcp_before_send = $before
    $result.tcp_seen = ($conns.GetEnumerator() | ForEach-Object { "$($_.Key) [$($_.Value)]" }) -join '; '
    $result.status = $c[15].Current.Name
    $result.progress = $c[12].GetCurrentPattern([System.Windows.Automation.RangeValuePattern]::Pattern).Current.Value
    $result.log = $c[17].GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).Current.Value
    $win.GetCurrentPattern([System.Windows.Automation.WindowPattern]::Pattern).Close()
    $exited = $p.WaitForExit(10000)
    $result.exited_on_close = $exited
    $result.exit_code = if ($exited) { $p.ExitCode } else { 'n/a' }
} finally {
    if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force }
}
$result | ConvertTo-Json
