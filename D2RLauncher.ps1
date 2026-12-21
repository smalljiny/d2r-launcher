<#
.SYNOPSIS
    Diablo II: Resurrected 다중 계정 런처.

.DESCRIPTION
    Battle.net 런처 없이 계정별로 D2R을 바로 실행한다.
      - 토큰 로그인(OTP 계정 가능) 또는 비밀번호 로그인
      - 단일 실행 핸들 해제로 여러 클라이언트 동시 실행
      - 게임 창 제목을 "D2R - <계정 이름>"으로 바꿔 구분
      - 이미 켜진 계정은 건너뛰고, 꺼진 계정만 다시 실행

    계정 정보: %LOCALAPPDATA%\D2RLauncher\accounts.json
    비밀번호와 토큰은 Windows DPAPI(현재 사용자)로 암호화해 저장한다.
    이 스크립트는 게임 실행 외의 네트워크 통신을 하지 않는다.

.EXAMPLE
    .\D2RLauncher.ps1                       # GUI
    .\D2RLauncher.ps1 -Launch 소서          # 한 계정 실행 (켜져 있으면 창을 앞으로)
    .\D2RLauncher.ps1 -All                  # 꺼진 계정 모두 실행
    .\D2RLauncher.ps1 -List                 # 상태 보기
    .\D2RLauncher.ps1 -CreateShortcuts      # 바탕화면 바로가기 만들기
#>
[CmdletBinding()]
param(
    [string[]]$Launch,
    [switch]$All,
    [switch]$List,
    [switch]$CreateShortcuts
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

$ScriptPath = $MyInvocation.MyCommand.Path
$ScriptDir = Split-Path -Parent $ScriptPath
$DataDir = Join-Path $env:LOCALAPPDATA 'D2RLauncher'
$StorePath = Join-Path $DataDir 'accounts.json'
$RunningPath = Join-Path $DataDir 'running.json'
$LogPath = Join-Path $DataDir 'launcher.log'

$TokenLoginUrl = 'https://us.battle.net/login/en/?externalChallenge=login&app=OSI'
$Regions = [ordered]@{ KR = 'kr.actual.battle.net'; NA = 'us.actual.battle.net'; EU = 'eu.actual.battle.net' }
$RegionCodes = @{ KR = 'KR'; NA = 'US'; EU = 'EU' }   # Battle.net이 레지스트리에 적는 값
$RegionNames = [ordered]@{ KR = '아시아 (KR)'; NA = '미주 (NA)'; EU = '유럽 (EU)' }   # 화면 표시용, $Regions와 같은 순서

# 게임은 -uid osi로 시작하면 아래 키의 WEB_TOKEN을 읽는다.
# Battle.net과 같은 엔트로피로 DPAPI 암호화해야 게임이 복호화할 수 있다.
$OsiKey = 'HKCU:\SOFTWARE\Blizzard Entertainment\Battle.net\Launch Options\OSI'
$TokenEntropy = [byte[]](0xC8, 0x76, 0xF4, 0xAE, 0x4C, 0x95, 0x2E, 0xFE, 0xF2, 0xFA, 0x0F, 0x54, 0x19, 0xC0, 0x9C, 0x43)

$LaunchTimeoutSec = 90     # 창이 뜨고 핸들이 닫힐 때까지 기다리는 최대 시간
$LockTimeoutSec = 180      # 다른 계정 실행이 끝나기를 기다리는 최대 시간

$script:GuiMode = $false
$script:Launching = $null
$script:StatusSink = $null

if (-not [Environment]::Is64BitProcess) {
    throw '64비트 PowerShell에서 실행해야 합니다.'
}

Add-Type -AssemblyName System.Windows.Forms, System.Drawing, System.Security
if (-not ('D2RNative' -as [type])) {
    Add-Type -Path (Join-Path $ScriptDir 'D2RNative.cs')
}

# ======================================================================== 공통

function Write-Log([string]$Message) {
    try {
        if (-not (Test-Path $DataDir)) { New-Item -ItemType Directory -Path $DataDir | Out-Null }
        Add-Content -Path $LogPath -Encoding UTF8 -Value ('{0:yyyy-MM-dd HH:mm:ss}  {1}' -f (Get-Date), $Message)
    } catch { }
}

function Write-Info([string]$Message) {
    Write-Log $Message
    if ($script:StatusSink) { & $script:StatusSink $Message } else { Write-Host $Message }
}

function Show-Error([string]$Message) {
    Write-Log "오류: $Message"
    [void][Windows.Forms.MessageBox]::Show($Message, 'D2R 런처', 'OK', 'Error')
}

# GUI에서는 창이 멈추지 않도록 기다리는 동안 메시지를 처리한다.
function Wait-Step([int]$Milliseconds) {
    if ($script:GuiMode) {
        $until = [DateTime]::UtcNow.AddMilliseconds($Milliseconds)
        while ([DateTime]::UtcNow -lt $until) {
            [Windows.Forms.Application]::DoEvents()
            Start-Sleep -Milliseconds 30
        }
    } else {
        Start-Sleep -Milliseconds $Milliseconds
    }
}

# Windows 명령줄 규칙에 맞게 인자를 따옴표로 감싼다 (비밀번호에 공백이나 " 가 있어도 안전하게).
function ConvertTo-ArgumentString([string[]]$Arguments) {
    $quoted = foreach ($a in $Arguments) {
        if ($a -eq '') { '""' }
        elseif ($a -notmatch '[\s"]') { $a }
        else { '"' + (([regex]::Replace($a, '(\\*)"', '$1$1\"')) -replace '(\\+)$', '$1$1') + '"' }
    }
    return ($quoted -join ' ')
}

function Split-ExtraArguments([string]$Text) {
    if (-not $Text) { return @() }
    return @([regex]::Matches($Text, '"([^"]*)"|(\S+)') | ForEach-Object {
            if ($_.Groups[1].Success) { $_.Groups[1].Value } else { $_.Groups[2].Value }
        })
}

# ======================================================================== 계정 저장소

function Protect-Secret([string]$Plain) {
    if (-not $Plain) { return '' }
    return (ConvertTo-SecureString -String $Plain -AsPlainText -Force | ConvertFrom-SecureString)
}

function Unprotect-Secret([string]$Encrypted) {
    if (-not $Encrypted) { return '' }
    $secure = ConvertTo-SecureString -String $Encrypted
    return (New-Object System.Management.Automation.PSCredential 'x', $secure).GetNetworkCredential().Password
}

# 브라우저 주소(http://localhost:0/?ST=KR-...&flowTrackingId=...)에서 토큰만 꺼낸다.
# Firefox의 gs.id 쿠키 값처럼 토큰만 붙여넣은 경우는 그대로 쓴다.
function Get-TokenFromInput([string]$Text) {
    $t = $Text.Trim()
    $m = [regex]::Match($t, '(?:^|[?&])ST=([^&#\s]+)')
    if ($m.Success) { return $m.Groups[1].Value }
    if ($t -match '://') { throw '주소에서 ST= 토큰을 찾지 못했습니다. 로그인 후 이동한 localhost 페이지의 주소 전체를 붙여넣으세요.' }
    return $t
}

function Get-DefaultTitle([string]$Name) { return "D2R - $Name" }

function New-Account {
    return [pscustomobject]@{
        Name      = ''
        Auth      = 'Token'      # Token | Password
        Email     = ''
        Secret    = ''           # DPAPI로 암호화된 비밀번호 또는 토큰
        Region    = 'KR'
        GamePath  = ''
        ExtraArgs = ''
    }
}

# 한글 입력기가 전각 모드일 때 들어오는 문자(１２３, ＡＢＣ, 전각 공백)를 반각으로 바꾸고,
# 연속된 공백은 하나로 줄여 앞뒤를 자른다. 이름과 이메일에만 쓰고 비밀번호와 토큰은 건드리지 않는다.
function ConvertTo-CleanText([string]$Text) {
    if ($null -eq $Text) { return '' }
    $sb = New-Object System.Text.StringBuilder
    foreach ($c in $Text.ToCharArray()) {
        $code = [int]$c
        if ($code -ge 0xFF01 -and $code -le 0xFF5E) { [void]$sb.Append([char]($code - 0xFEE0)) }
        elseif ($code -eq 0x3000) { [void]$sb.Append(' ') }
        else { [void]$sb.Append($c) }
    }
    return ([regex]::Replace($sb.ToString(), '\s+', ' ')).Trim()
}

function ConvertTo-Account($Raw) {
    $a = New-Account
    foreach ($p in $a.PSObject.Properties) {
        $src = $Raw.PSObject.Properties[$p.Name]
        if ($src -and $null -ne $src.Value) { $p.Value = [string]$src.Value }
    }
    if ($a.Auth -notin 'Token', 'Password') { $a.Auth = 'Token' }
    if (-not $Regions.Contains($a.Region)) { $a.Region = 'KR' }
    return $a
}

function Get-Accounts {
    $list = New-Object System.Collections.ArrayList
    $changed = $false
    if (Test-Path $StorePath) {
        $store = Get-Content -Raw -Encoding UTF8 -Path $StorePath | ConvertFrom-Json
        if ($store -and $store.PSObject.Properties['Accounts']) {
            foreach ($raw in @($store.Accounts)) { [void]$list.Add((ConvertTo-Account $raw)) }
        }
    }
    # 예전에 전각 문자로 저장된 이름과 이메일을 정리한다. 정리한 이름이 다른 계정과 겹치면 그대로 둔다.
    foreach ($a in $list) {
        $email = ConvertTo-CleanText $a.Email
        if ($email -ne $a.Email) { $a.Email = $email; $changed = $true }
        $name = ConvertTo-CleanText $a.Name
        if ($name -ne $a.Name -and $name -and -not @($list | Where-Object { $_ -ne $a -and $_.Name -eq $name }).Count) {
            Write-Log "계정 이름 정리: '$($a.Name)' -> '$name'"
            $a.Name = $name
            $changed = $true
        }
    }
    if ($changed) { Save-Accounts $list }
    return , $list
}

function Save-Accounts($Accounts) {
    if (-not (Test-Path $DataDir)) { New-Item -ItemType Directory -Path $DataDir | Out-Null }
    $json = ConvertTo-Json -Depth 5 -InputObject ([ordered]@{ Version = 1; Accounts = @($Accounts) })
    Set-Content -Path $StorePath -Encoding UTF8 -Value $json
}

# 예전 이름으로 만든 바로가기나 실행 기록도 찾을 수 있도록, 정리한 이름으로도 비교한다.
function Find-Account($Accounts, [string]$Name) {
    $clean = ConvertTo-CleanText $Name
    foreach ($a in $Accounts) { if ($a.Name -eq $Name -or $a.Name -eq $clean) { return $a } }
    return $null
}

function Get-GameInstalls {
    $roots = @(${env:ProgramFiles(x86)}, $env:ProgramFiles) | Where-Object { $_ } | Select-Object -Unique
    $found = foreach ($r in $roots) {
        Get-ChildItem -Path $r -Directory -Filter 'Diablo II Resurrected*' -ErrorAction SilentlyContinue |
            Where-Object { Test-Path (Join-Path $_.FullName 'D2R.exe') } |
            Select-Object -ExpandProperty FullName
    }
    return @($found | Sort-Object)
}

# ======================================================================== 실행 상태

function Get-StartKey($Process) {
    try { return $Process.StartTime.ToFileTimeUtc().ToString() } catch { return '' }
}

function Read-RunningEntries {
    if (-not (Test-Path $RunningPath)) { return @() }
    # PS 5.1의 ConvertFrom-Json은 배열을 객체 하나로 내보내므로 변수에 받은 뒤 펼친다.
    try { $parsed = Get-Content -Raw -Path $RunningPath | ConvertFrom-Json } catch { return @() }
    return @($parsed | Where-Object { $_ -and $_.PSObject.Properties['Pid'] })
}

function Write-RunningEntries($Entries) {
    if (-not (Test-Path $DataDir)) { New-Item -ItemType Directory -Path $DataDir | Out-Null }
    Set-Content -Path $RunningPath -Encoding UTF8 -Value (ConvertTo-Json -InputObject @($Entries))
}

function Add-RunningEntry([string]$Name, $Process) {
    $alive = @(Get-Process -Name D2R -ErrorAction SilentlyContinue)
    $kept = @(Read-RunningEntries | Where-Object {
            $e = $_
            $e.Name -ne $Name -and @($alive | Where-Object { $_.Id -eq $e.Pid -and (Get-StartKey $_) -eq $e.Start }).Count -gt 0
        })
    $kept += [pscustomobject]@{ Name = $Name; Pid = $Process.Id; Start = (Get-StartKey $Process) }
    Write-RunningEntries $kept
}

# 계정별 실행 상태를 구한다.
#   1) 창 제목이 "D2R - <이름>"이면 그 계정
#   2) 아니면 이 런처가 실행하며 기록해 둔 pid로 판단하고, 게임이 제목을 되돌렸으면 다시 바꾼다.
function Get-Status($Accounts) {
    $byName = @{}
    $unknown = 0
    $entries = Read-RunningEntries
    foreach ($p in @(Get-Process -Name D2R -ErrorAction SilentlyContinue)) {
        $title = [D2RNative]::MainWindowTitle($p.Id)
        $owner = $null
        foreach ($a in $Accounts) {
            if ($title -and $title -eq (Get-DefaultTitle $a.Name)) { $owner = $a; break }
        }
        if (-not $owner) {
            $startKey = Get-StartKey $p
            foreach ($e in $entries) {
                if ($e.Pid -eq $p.Id -and $e.Start -eq $startKey) { $owner = Find-Account $Accounts $e.Name; break }
            }
            if ($owner -and $title) { [void][D2RNative]::SetMainWindowTitle($p.Id, (Get-DefaultTitle $owner.Name)) }
        }
        if ($owner -and -not $byName.ContainsKey($owner.Name)) { $byName[$owner.Name] = $p.Id } else { $unknown++ }
    }
    return [pscustomobject]@{ Running = $byName; Unknown = $unknown }
}

# ======================================================================== 실행

function Write-LaunchToken([string]$Token, [string]$Region) {
    $protected = [Security.Cryptography.ProtectedData]::Protect(
        [Text.Encoding]::UTF8.GetBytes($Token), $TokenEntropy, [Security.Cryptography.DataProtectionScope]::CurrentUser)
    if (-not (Test-Path $OsiKey)) { New-Item -Path $OsiKey -Force | Out-Null }
    Set-ItemProperty -Path $OsiKey -Name WEB_TOKEN -Value $protected -Type Binary
    Set-ItemProperty -Path $OsiKey -Name REGION -Value $RegionCodes[$Region] -Type String
}

function Unlock-RunningGames {
    foreach ($p in @(Get-Process -Name D2R -ErrorAction SilentlyContinue)) {
        $err = $null
        $r = [D2RNative]::CloseInstanceGuard($p.Id, [ref]$err)
        if ($r -eq 1) { Write-Log "실행 중인 D2R(pid $($p.Id))의 단일 실행 핸들 해제" }
        elseif ($r -lt 0) { Write-Log "D2R(pid $($p.Id)) 핸들 해제 실패: $err" }
    }
}

# 계정 하나를 실행한다. 이미 켜져 있으면 창을 앞으로 가져오고 $false를 돌려준다.
function Start-Account($Accounts, $Account) {
    $name = $Account.Name
    $status = Get-Status $Accounts
    if ($status.Running.ContainsKey($name)) {
        [void][D2RNative]::Activate($status.Running[$name])
        Write-Info "$name : 이미 실행 중입니다."
        return $false
    }

    $exe = Join-Path $Account.GamePath 'D2R.exe'
    if (-not (Test-Path $exe)) { throw "$name : D2R.exe를 찾을 수 없습니다 ($exe)" }
    $secret = Unprotect-Secret $Account.Secret
    if (-not $secret) { throw "$name : 저장된 토큰/비밀번호가 없습니다. 계정 설정에서 입력하세요." }

    $gameArgs = @('-address', $Regions[$Account.Region])
    if ($Account.Auth -eq 'Token') {
        $gameArgs += @('-uid', 'osi')
    } else {
        if (-not $Account.Email) { throw "$name : 이메일이 없습니다." }
        $gameArgs += @('-username', $Account.Email, '-password', $secret)
    }
    $gameArgs += Split-ExtraArguments $Account.ExtraArgs

    # 토큰은 레지스트리 한 곳을 같이 쓰므로, 실행은 한 번에 한 계정씩 (바로가기와 GUI 사이에서도).
    $mutex = New-Object System.Threading.Mutex($false, 'Local\D2RLauncher.Launch')
    $owned = $false
    try {
        $deadline = [DateTime]::UtcNow.AddSeconds($LockTimeoutSec)
        while (-not $owned) {
            try { $owned = $mutex.WaitOne(0) } catch [System.Threading.AbandonedMutexException] { $owned = $true }
            if ($owned) { break }
            if ([DateTime]::UtcNow -gt $deadline) { throw "$name : 다른 계정의 실행이 끝나지 않아 포기했습니다." }
            Write-Info "$name : 다른 계정 실행이 끝나기를 기다리는 중..."
            Wait-Step 500
        }

        # 기다리는 사이 다른 곳에서 켰을 수 있다.
        $status = Get-Status $Accounts
        if ($status.Running.ContainsKey($name)) {
            Write-Info "$name : 이미 실행 중입니다."
            return $false
        }

        $script:Launching = $name
        Unlock-RunningGames
        if ($Account.Auth -eq 'Token') { Write-LaunchToken $secret $Account.Region }

        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $exe
        $psi.Arguments = ConvertTo-ArgumentString $gameArgs
        $psi.WorkingDirectory = $Account.GamePath
        $psi.UseShellExecute = $false
        $process = [System.Diagnostics.Process]::Start($psi)
        $secret = $null; $psi = $null
        Add-RunningEntry $name $process
        Write-Info "$name : 실행 중... (pid $($process.Id), $($Account.Auth), $($Account.Region))"

        # 게임은 시작 직후 단일 실행 이벤트를 만들고, 그다음 창을 띄운다.
        # 토큰은 창이 뜰 때쯤이면 이미 읽혔으므로 그때 다음 계정에게 차례를 넘긴다.
        $title = Get-DefaultTitle $name
        $guardDone = $false
        $titleDone = $false
        $deadline = [DateTime]::UtcNow.AddSeconds($LaunchTimeoutSec)
        while (-not ($guardDone -and $titleDone)) {
            if ($process.HasExited) { throw "$name : 게임이 곧바로 종료되었습니다. (종료 코드 $($process.ExitCode))" }
            if (-not $guardDone) {
                $err = $null
                $r = [D2RNative]::CloseInstanceGuard($process.Id, [ref]$err)
                if ($r -eq 1) { $guardDone = $true }
                elseif ($r -lt 0) { $guardDone = $true; Write-Info "$name : 단일 실행 핸들 해제 실패 - 다른 계정을 더 켤 수 없을 수 있습니다. ($err)" }
            }
            if (-not $titleDone) { $titleDone = [D2RNative]::SetMainWindowTitle($process.Id, $title) }
            if ([DateTime]::UtcNow -gt $deadline) {
                Write-Info "$name : 시간 안에 창이 뜨지 않았습니다. (핸들 해제: $guardDone, 창 제목: $titleDone)"
                break
            }
            Wait-Step 300
        }
        if ($guardDone -and $titleDone) { Write-Info "$name : 실행 완료" }
        return $true
    } finally {
        $script:Launching = $null
        if ($owned) { $mutex.ReleaseMutex() }
        $mutex.Dispose()
    }
}

function Start-OfflineAccounts($Accounts) {
    $status = Get-Status $Accounts
    $targets = @($Accounts | Where-Object { -not $status.Running.ContainsKey($_.Name) })
    if ($targets.Count -eq 0) { Write-Info '모든 계정이 이미 실행 중입니다.'; return }
    foreach ($a in $targets) { [void](Start-Account $Accounts $a) }
}

function Stop-Account($Accounts, $Account) {
    $status = Get-Status $Accounts
    if (-not $status.Running.ContainsKey($Account.Name)) { return }
    $gamePid = $status.Running[$Account.Name]
    if ([D2RNative]::RequestClose($gamePid)) { Write-Info "$($Account.Name) : 종료 요청을 보냈습니다." }
    else { Write-Info "$($Account.Name) : 창을 찾지 못해 종료 요청을 보내지 못했습니다." }
}

# ======================================================================== 바로가기

function New-DesktopShortcuts($Accounts) {
    $desktop = [Environment]::GetFolderPath('Desktop')
    $shell = New-Object -ComObject WScript.Shell
    $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $base = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$ScriptPath`""

    # 이 런처가 만든 계정 바로가기를 먼저 지운다 (이름이 바뀌었거나 삭제된 계정의 바로가기 정리).
    foreach ($old in @(Get-ChildItem -Path $desktop -Filter '*.lnk' -ErrorAction SilentlyContinue)) {
        $existing = $shell.CreateShortcut($old.FullName)
        if ($existing.Arguments.Contains("-File `"$ScriptPath`"") -and $existing.Arguments.Contains(' -Launch ')) {
            Remove-Item -LiteralPath $old.FullName
        }
    }

    $made = @()
    $make = {
        param($FileName, $Arguments, $Icon, $Description)
        $path = Join-Path $desktop "$FileName.lnk"
        $lnk = $shell.CreateShortcut($path)
        $lnk.TargetPath = $powershell
        $lnk.Arguments = $Arguments
        $lnk.WorkingDirectory = $ScriptDir
        $lnk.Description = $Description
        if ($Icon) { $lnk.IconLocation = "$Icon,0" }
        $lnk.Save()
        $path
    }

    $firstExe = @($Accounts | ForEach-Object { Join-Path $_.GamePath 'D2R.exe' } | Where-Object { Test-Path $_ }) | Select-Object -First 1
    $made += & $make 'D2R 런처' $base $firstExe 'D2R 다중 계정 런처'
    foreach ($a in $Accounts) {
        $exe = Join-Path $a.GamePath 'D2R.exe'
        if (-not (Test-Path $exe)) { $exe = $firstExe }
        $made += & $make (Get-DefaultTitle $a.Name) "$base -Launch `"$($a.Name)`"" $exe "D2R 실행: $($a.Name)"
    }
    return $made
}

# ======================================================================== GUI: 계정 설정

function Show-AccountEditor {
    $accounts = Get-Accounts
    $installs = Get-GameInstalls

    $form = New-Object Windows.Forms.Form
    $form.Text = '계정 설정'
    $form.StartPosition = 'CenterParent'
    $form.FormBorderStyle = 'FixedDialog'
    $form.MaximizeBox = $false
    $form.MinimizeBox = $false
    $form.Font = New-Object Drawing.Font('Malgun Gothic', 9.5)
    $form.AutoSize = $true
    $form.AutoSizeMode = 'GrowAndShrink'
    $form.Padding = New-Object Windows.Forms.Padding(10)

    $layout = New-Object Windows.Forms.TableLayoutPanel
    $layout.ColumnCount = 2
    $layout.AutoSize = $true
    $form.Controls.Add($layout)

    # 왼쪽: 계정 목록
    $left = New-Object Windows.Forms.FlowLayoutPanel
    $left.FlowDirection = 'TopDown'
    $left.AutoSize = $true
    $listBox = New-Object Windows.Forms.ListBox
    $listBox.Width = 160
    $listBox.Height = 260
    $btnNew = New-Object Windows.Forms.Button -Property @{ Text = '새 계정'; Width = 160; Height = 30 }
    $btnDelete = New-Object Windows.Forms.Button -Property @{ Text = '삭제'; Width = 160; Height = 30 }
    $left.Controls.AddRange(@($listBox, $btnNew, $btnDelete))
    $layout.Controls.Add($left, 0, 0)

    # 오른쪽: 입력 칸
    $fields = New-Object Windows.Forms.TableLayoutPanel
    $fields.ColumnCount = 3
    $fields.AutoSize = $true
    $fields.Padding = New-Object Windows.Forms.Padding(10, 0, 0, 0)
    $layout.Controls.Add($fields, 1, 0)

    $row = 0
    $addRow = {
        param($LabelText, $Control, $Extra)
        $label = New-Object Windows.Forms.Label -Property @{ Text = $LabelText; AutoSize = $true; Anchor = 'Left'; Margin = (New-Object Windows.Forms.Padding(0, 8, 6, 0)) }
        $fields.Controls.Add($label, 0, $script:editorRow)
        $fields.Controls.Add($Control, 1, $script:editorRow)
        if ($Extra) { $fields.Controls.Add($Extra, 2, $script:editorRow) }
        $script:editorRow++
        $label
    }
    $script:editorRow = $row

    $txtName = New-Object Windows.Forms.TextBox -Property @{ Width = 300 }
    $cmbAuth = New-Object Windows.Forms.ComboBox -Property @{ Width = 300; DropDownStyle = 'DropDownList' }
    [void]$cmbAuth.Items.AddRange(@('토큰 (OTP 계정 가능)', '비밀번호 (OTP 없는 계정만)'))
    $txtEmail = New-Object Windows.Forms.TextBox -Property @{ Width = 300 }
    $txtSecret = New-Object Windows.Forms.TextBox -Property @{ Width = 300; UseSystemPasswordChar = $true }
    $btnTokenPage = New-Object Windows.Forms.Button -Property @{ Text = '토큰 받기'; AutoSize = $true }
    $lblSecretHint = New-Object Windows.Forms.Label -Property @{ AutoSize = $true; ForeColor = [Drawing.Color]::DimGray; MaximumSize = (New-Object Drawing.Size(300, 0)) }
    $cmbRegion = New-Object Windows.Forms.ComboBox -Property @{ Width = 300; DropDownStyle = 'DropDownList' }
    [void]$cmbRegion.Items.AddRange(@($RegionNames.Values))
    $cmbPath = New-Object Windows.Forms.ComboBox -Property @{ Width = 300 }
    [void]$cmbPath.Items.AddRange(@($installs))
    $btnBrowse = New-Object Windows.Forms.Button -Property @{ Text = '찾기'; AutoSize = $true }
    $txtExtra = New-Object Windows.Forms.TextBox -Property @{ Width = 300 }
    $btnSave = New-Object Windows.Forms.Button -Property @{ Text = '저장'; Width = 120; Height = 32 }

    [void](& $addRow '이름' $txtName $null)
    [void](& $addRow '로그인 방식' $cmbAuth $null)
    $lblEmail = & $addRow '이메일' $txtEmail $null
    $lblSecret = & $addRow '토큰' $txtSecret $btnTokenPage
    [void](& $addRow '' $lblSecretHint $null)
    [void](& $addRow '지역' $cmbRegion $null)
    [void](& $addRow '게임 폴더' $cmbPath $btnBrowse)
    [void](& $addRow '추가 실행 인자' $txtExtra $null)
    [void](& $addRow '' $btnSave $null)

    $state = @{ Current = $null; IsNew = $false }

    $refreshList = {
        $listBox.Items.Clear()
        foreach ($a in $accounts) { [void]$listBox.Items.Add($a.Name) }
    }

    $updateAuthUi = {
        $isToken = $cmbAuth.SelectedIndex -eq 0
        $txtEmail.Enabled = -not $isToken
        $lblEmail.Enabled = -not $isToken
        $btnTokenPage.Visible = $isToken
        $lblSecret.Text = $(if ($isToken) { '토큰' } else { '비밀번호' })
        $has = $state.Current -and $state.Current.Secret -and (($state.Current.Auth -eq 'Token') -eq $isToken)
        if ($isToken) {
            $lblSecretHint.Text = $(if ($has) { '토큰이 저장되어 있습니다. 바꿀 때만 붙여넣으세요.' } else { '[토큰 받기]로 로그인한 뒤, 이동한 localhost 페이지의 주소 전체를 붙여넣으세요.' })
        } else {
            $lblSecretHint.Text = $(if ($has) { '비밀번호가 저장되어 있습니다. 바꿀 때만 입력하세요.' } else { 'Battle.net 비밀번호. OTP가 켜진 계정은 토큰 방식을 쓰세요.' })
        }
    }

    $loadAccount = {
        param($Account, $IsNew)
        $state.Current = $Account
        $state.IsNew = $IsNew
        $txtName.Text = $Account.Name
        $cmbAuth.SelectedIndex = $(if ($Account.Auth -eq 'Token') { 0 } else { 1 })
        $txtEmail.Text = $Account.Email
        $txtSecret.Text = ''
        $cmbRegion.SelectedIndex = [array]::IndexOf(@($Regions.Keys), $Account.Region)
        $cmbPath.Text = $Account.GamePath
        $txtExtra.Text = $Account.ExtraArgs
        & $updateAuthUi
        $txtName.Focus() | Out-Null
    }

    $newAccount = {
        $a = New-Account
        $used = @($accounts | ForEach-Object { $_.GamePath })
        $free = @($installs | Where-Object { $_ -notin $used })
        $a.GamePath = $(if ($free.Count -gt 0) { $free[0] } elseif ($installs.Count -gt 0) { $installs[0] } else { '' })
        $listBox.ClearSelected()
        & $loadAccount $a $true
    }

    $listBox.Add_SelectedIndexChanged({
            if ($listBox.SelectedIndex -ge 0) { & $loadAccount $accounts[$listBox.SelectedIndex] $false }
        })
    $cmbAuth.Add_SelectedIndexChanged({ & $updateAuthUi })
    $btnNew.Add_Click({ & $newAccount })

    $btnDelete.Add_Click({
            if ($listBox.SelectedIndex -lt 0) { return }
            $a = $accounts[$listBox.SelectedIndex]
            $answer = [Windows.Forms.MessageBox]::Show("'$($a.Name)' 계정을 삭제할까요?", '계정 설정', 'YesNo', 'Question')
            if ($answer -ne 'Yes') { return }
            $accounts.Remove($a)
            Save-Accounts $accounts
            & $refreshList
            & $newAccount
        })

    $btnTokenPage.Add_Click({
            $edge = Join-Path ${env:ProgramFiles(x86)} 'Microsoft\Edge\Application\msedge.exe'
            if (Test-Path $edge) { Start-Process -FilePath $edge -ArgumentList '--inprivate', $TokenLoginUrl }
            else { Start-Process $TokenLoginUrl }
            [void][Windows.Forms.MessageBox]::Show(
                "브라우저에서 이 계정으로 로그인하세요.`n`n" +
                "로그인이 끝나면 '사이트에 연결할 수 없음' 같은 페이지로 이동합니다. 정상입니다.`n" +
                "그 페이지의 주소(http://localhost:0/?ST=...) 전체를 복사해서 토큰 칸에 붙여넣으세요.`n`n" +
                "다른 계정의 토큰을 받기 전에는 InPrivate 창을 모두 닫으세요.`n" +
                "토큰은 계정 접근 권한과 같습니다. 아무에게도 보여주지 마세요.",
                '토큰 받기', 'OK', 'Information')
        })

    $btnBrowse.Add_Click({
            $dlg = New-Object Windows.Forms.FolderBrowserDialog
            $dlg.Description = 'D2R.exe가 있는 폴더를 고르세요.'
            if ($cmbPath.Text -and (Test-Path $cmbPath.Text)) { $dlg.SelectedPath = $cmbPath.Text }
            if ($dlg.ShowDialog($form) -eq 'OK') { $cmbPath.Text = $dlg.SelectedPath }
        })

    $btnSave.Add_Click({
            try {
                $a = $state.Current
                $name = ConvertTo-CleanText $txtName.Text
                $txtName.Text = $name
                $txtEmail.Text = ConvertTo-CleanText $txtEmail.Text
                if (-not $name) { throw '이름을 입력하세요.' }
                if ($name.IndexOfAny([IO.Path]::GetInvalidFileNameChars()) -ge 0) { throw '이름에 \ / : * ? " < > | 는 쓸 수 없습니다.' }
                foreach ($o in $accounts) { if ($o -ne $a -and $o.Name -eq $name) { throw "'$name' 계정이 이미 있습니다." } }

                $auth = $(if ($cmbAuth.SelectedIndex -eq 0) { 'Token' } else { 'Password' })
                $path = $cmbPath.Text.Trim()
                if (-not (Test-Path (Join-Path $path 'D2R.exe'))) { throw "게임 폴더에 D2R.exe가 없습니다: $path" }
                if ($auth -eq 'Password' -and -not $txtEmail.Text.Trim()) { throw '이메일을 입력하세요.' }

                $secretInput = $txtSecret.Text
                $newSecret = $null
                if ($secretInput.Trim()) {
                    $plain = $(if ($auth -eq 'Token') { Get-TokenFromInput $secretInput } else { $secretInput })
                    $newSecret = Protect-Secret $plain
                } elseif (-not $a.Secret -or $a.Auth -ne $auth) {
                    throw $(if ($auth -eq 'Token') { '토큰을 붙여넣으세요.' } else { '비밀번호를 입력하세요.' })
                }

                $a.Name = $name
                $a.Auth = $auth
                $a.Email = $txtEmail.Text.Trim()
                if ($newSecret) { $a.Secret = $newSecret }
                $a.Region = @($Regions.Keys)[$cmbRegion.SelectedIndex]
                $a.GamePath = $path
                $a.ExtraArgs = $txtExtra.Text.Trim()
                if ($state.IsNew) { [void]$accounts.Add($a); $state.IsNew = $false }

                Save-Accounts $accounts
                & $refreshList
                $listBox.SelectedIndex = $accounts.IndexOf($a)
                [void][Windows.Forms.MessageBox]::Show("'$name' 계정을 저장했습니다.", '계정 설정', 'OK', 'Information')
            } catch {
                [void][Windows.Forms.MessageBox]::Show($_.Exception.Message, '계정 설정', 'OK', 'Warning')
            }
        })

    & $refreshList
    if ($accounts.Count -gt 0) { $listBox.SelectedIndex = 0 } else { & $newAccount }
    [void]$form.ShowDialog()
    $form.Dispose()
}

# ======================================================================== GUI: 메인 창

function Show-MainWindow {
    $script:GuiMode = $true
    [Windows.Forms.Application]::EnableVisualStyles()

    $form = New-Object Windows.Forms.Form
    $form.Text = 'D2R 런처'
    $form.StartPosition = 'CenterScreen'
    $form.FormBorderStyle = 'FixedSingle'
    $form.MaximizeBox = $false
    $form.Font = New-Object Drawing.Font('Malgun Gothic', 10)
    $form.AutoSize = $true
    $form.AutoSizeMode = 'GrowAndShrink'
    $form.Padding = New-Object Windows.Forms.Padding(12)
    $firstExe = Get-GameInstalls | Select-Object -First 1
    if ($firstExe) { try { $form.Icon = [Drawing.Icon]::ExtractAssociatedIcon((Join-Path $firstExe 'D2R.exe')) } catch { } }

    $root = New-Object Windows.Forms.TableLayoutPanel
    $root.ColumnCount = 1
    $root.AutoSize = $true
    $form.Controls.Add($root)

    $grid = New-Object Windows.Forms.TableLayoutPanel
    $grid.ColumnCount = 5
    $grid.AutoSize = $true
    $root.Controls.Add($grid, 0, 0)

    $buttons = New-Object Windows.Forms.FlowLayoutPanel
    $buttons.AutoSize = $true
    $buttons.Margin = New-Object Windows.Forms.Padding(0, 12, 0, 0)
    $btnAll = New-Object Windows.Forms.Button -Property @{ Text = '꺼진 계정 모두 실행'; AutoSize = $true; Height = 34 }
    $btnSettings = New-Object Windows.Forms.Button -Property @{ Text = '계정 설정'; AutoSize = $true; Height = 34 }
    $btnShortcuts = New-Object Windows.Forms.Button -Property @{ Text = '바탕화면 바로가기 만들기'; AutoSize = $true; Height = 34 }
    $buttons.Controls.AddRange(@($btnAll, $btnSettings, $btnShortcuts))
    $root.Controls.Add($buttons, 0, 1)

    $lblMessage = New-Object Windows.Forms.Label -Property @{ AutoSize = $true; ForeColor = [Drawing.Color]::DimGray; MaximumSize = (New-Object Drawing.Size(520, 0)); Margin = (New-Object Windows.Forms.Padding(3, 10, 3, 0)) }
    $root.Controls.Add($lblMessage, 0, 2)
    $script:StatusSink = { param($m) $lblMessage.Text = $m; [Windows.Forms.Application]::DoEvents() }.GetNewClosure()

    $ui = @{ Accounts = $null; Rows = @{}; Busy = $false; Refreshing = $false; Unknown = $null }

    $invokeSafe = {
        param([scriptblock]$Action)
        if ($ui.Busy) { return }
        $ui.Busy = $true
        & $refreshStatus
        try { & $Action } catch { Show-Error $_.Exception.Message } finally { $ui.Busy = $false; & $refreshStatus }
    }

    $buildRows = {
        $ui.Accounts = Get-Accounts
        $grid.SuspendLayout()
        $grid.Controls.Clear()
        $grid.RowStyles.Clear()
        $ui.Rows = @{}
        $r = 0
        if ($ui.Accounts.Count -eq 0) {
            $grid.Controls.Add((New-Object Windows.Forms.Label -Property @{ Text = '[계정 설정]에서 계정을 추가하세요.'; AutoSize = $true }), 0, 0)
        }
        foreach ($a in $ui.Accounts) {
            $lblName = New-Object Windows.Forms.Label -Property @{ Text = $a.Name; AutoSize = $true; Anchor = 'Left'; Font = (New-Object Drawing.Font('Malgun Gothic', 11, [Drawing.FontStyle]::Bold)); Margin = (New-Object Windows.Forms.Padding(3, 6, 16, 6)) }
            $lblState = New-Object Windows.Forms.Label -Property @{ Text = '...'; AutoSize = $true; Anchor = 'Left'; MinimumSize = (New-Object Drawing.Size(110, 0)) }
            $cmbRegion = New-Object Windows.Forms.ComboBox -Property @{ DropDownStyle = 'DropDownList'; Width = 115; Anchor = 'Left'; Tag = $a.Name; Margin = (New-Object Windows.Forms.Padding(3, 3, 12, 3)) }
            [void]$cmbRegion.Items.AddRange(@($RegionNames.Values))
            $cmbRegion.SelectedIndex = [array]::IndexOf(@($Regions.Keys), $a.Region)
            # 선택을 채운 뒤에 연결해야 처음 표시할 때 저장되지 않는다.
            $cmbRegion.Add_SelectedIndexChanged({
                    $n = $this.Tag
                    $region = @($Regions.Keys)[$this.SelectedIndex]
                    try {
                        # 다른 곳(계정 설정, 바로가기)과 어긋나지 않도록 저장된 목록을 다시 읽어 그 계정만 바꾼다.
                        $all = Get-Accounts
                        $acc = Find-Account $all $n
                        if (-not $acc -or $acc.Region -eq $region) { return }
                        $acc.Region = $region
                        Save-Accounts $all
                        $ui.Accounts = $all
                        $note = $(if ((Get-Status $all).Running.ContainsKey($n)) { ' 지금 실행 중인 게임에는 다음 실행부터 적용됩니다.' } else { '' })
                        Write-Info "$n : 접속 서버 → $($RegionNames[$region]).$note"
                    } catch {
                        Show-Error $_.Exception.Message
                    }
                })
            $btnStart = New-Object Windows.Forms.Button -Property @{ Text = '실행'; Width = 70; Height = 32; Tag = $a.Name }
            $btnStop = New-Object Windows.Forms.Button -Property @{ Text = '종료'; Width = 70; Height = 32; Tag = $a.Name }
            $btnStart.Add_Click({
                    $n = $this.Tag
                    & $invokeSafe { [void](Start-Account $ui.Accounts (Find-Account $ui.Accounts $n)) }
                })
            $btnStop.Add_Click({
                    $n = $this.Tag
                    $answer = [Windows.Forms.MessageBox]::Show("'$n' 게임을 종료할까요?", 'D2R 런처', 'YesNo', 'Question')
                    if ($answer -eq 'Yes') { & $invokeSafe { Stop-Account $ui.Accounts (Find-Account $ui.Accounts $n) } }
                })
            $grid.Controls.Add($lblName, 0, $r)
            $grid.Controls.Add($cmbRegion, 1, $r)
            $grid.Controls.Add($lblState, 2, $r)
            $grid.Controls.Add($btnStart, 3, $r)
            $grid.Controls.Add($btnStop, 4, $r)
            $ui.Rows[$a.Name] = @{ Region = $cmbRegion; State = $lblState; Start = $btnStart; Stop = $btnStop }
            $r++
        }
        $grid.ResumeLayout()
    }

    $refreshStatus = {
        if ($ui.Refreshing -or $null -eq $ui.Accounts) { return }
        $ui.Refreshing = $true
        try {
            $status = Get-Status $ui.Accounts
            foreach ($a in $ui.Accounts) {
                $row = $ui.Rows[$a.Name]
                $running = $status.Running.ContainsKey($a.Name)
                if ($script:Launching -eq $a.Name) {
                    $row.State.Text = '◐ 시작 중'; $row.State.ForeColor = [Drawing.Color]::DarkOrange
                } elseif ($running) {
                    $row.State.Text = '● 실행 중'; $row.State.ForeColor = [Drawing.Color]::ForestGreen
                } else {
                    $row.State.Text = '○ 꺼짐'; $row.State.ForeColor = [Drawing.Color]::Gray
                }
                $row.Start.Text = $(if ($running) { '보기' } else { '실행' })
                $row.Start.Enabled = -not $ui.Busy
                $row.Stop.Enabled = $running -and -not $ui.Busy
                $row.Region.Enabled = -not $ui.Busy
            }
            $btnAll.Enabled = -not $ui.Busy -and $ui.Accounts.Count -gt 0
            $btnSettings.Enabled = -not $ui.Busy
            $btnShortcuts.Enabled = -not $ui.Busy -and $ui.Accounts.Count -gt 0
            if ($status.Unknown -ne $ui.Unknown) {
                $ui.Unknown = $status.Unknown
                if ($status.Unknown -gt 0 -and -not $ui.Busy) { $lblMessage.Text = "계정을 알 수 없는 D2R $($status.Unknown)개가 실행 중입니다. (Battle.net에서 켠 클라이언트)" }
            }
        } catch {
            Write-Log "상태 갱신 오류: $($_.Exception.Message)"
        } finally {
            $ui.Refreshing = $false
        }
    }

    $btnAll.Add_Click({ & $invokeSafe { Start-OfflineAccounts $ui.Accounts } })
    $btnSettings.Add_Click({
            if ($ui.Busy) { return }
            Show-AccountEditor
            & $buildRows
            & $refreshStatus
        })
    $btnShortcuts.Add_Click({
            & $invokeSafe {
                $made = New-DesktopShortcuts $ui.Accounts
                [void][Windows.Forms.MessageBox]::Show("바탕화면에 바로가기를 만들었습니다.`n`n" + (($made | ForEach-Object { Split-Path -Leaf $_ }) -join "`n"), 'D2R 런처', 'OK', 'Information')
            }
        })

    $timer = New-Object Windows.Forms.Timer
    $timer.Interval = 2000
    $timer.Add_Tick({ & $refreshStatus })

    $form.Add_Shown({
            & $buildRows
            & $refreshStatus
            $timer.Start()
            if ($ui.Accounts.Count -eq 0) { $btnSettings.PerformClick() }
        })
    $form.Add_FormClosed({ $timer.Stop() })

    [void]$form.ShowDialog()
    $timer.Dispose()
    $form.Dispose()
}

# ======================================================================== 진입점

try {
    if ($List) {
        $accounts = Get-Accounts
        $status = Get-Status $accounts
        foreach ($a in $accounts) {
            $s = $(if ($status.Running.ContainsKey($a.Name)) { "실행 중 (pid $($status.Running[$a.Name]))" } else { '꺼짐' })
            '{0,-16} {1,-9} {2,-3} {3}  {4}' -f $a.Name, $a.Auth, $a.Region, $s, $a.GamePath
        }
        if ($status.Unknown -gt 0) { "계정을 알 수 없는 D2R: $($status.Unknown)개" }
    } elseif ($CreateShortcuts) {
        New-DesktopShortcuts (Get-Accounts)
    } elseif ($Launch -or $All) {
        $accounts = Get-Accounts
        if ($All) {
            Start-OfflineAccounts $accounts
        } else {
            foreach ($n in $Launch) {
                $a = Find-Account $accounts $n
                if (-not $a) { throw "'$n' 계정이 없습니다. 등록된 계정: $((@($accounts | ForEach-Object { $_.Name })) -join ', ')" }
                [void](Start-Account $accounts $a)
            }
        }
    } else {
        Show-MainWindow
    }
} catch {
    Show-Error $_.Exception.Message
    exit 1
}
