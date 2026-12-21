<#
.SYNOPSIS
    Diablo II: Resurrected 다중 계정 런처.

.DESCRIPTION
    Battle.net 런처 없이 계정별로 D2R을 바로 실행한다.
      - 토큰 로그인(OTP 계정 가능) 또는 비밀번호 로그인
      - 단일 실행 핸들 해제로 여러 클라이언트 동시 실행
      - 게임 창 제목을 "D2R - <계정 이름>"으로 바꿔 구분
      - 이미 켜진 계정은 건너뛰고, 꺼진 계정만 다시 실행
      - 창을 닫으면 트레이로 숨어 계속 실행

    계정 정보: %LOCALAPPDATA%\D2RLauncher\accounts.json
    비밀번호와 토큰은 Windows Hello(PIN/지문)로 잠긴 마스터 키로 암호화해 저장한다 (D2RHello.cs).
    런처를 열 때 한 번 Windows Hello로 확인하고, 런처가 실행 중인 동안은 다시 묻지 않는다.
    이 스크립트는 게임 실행 외의 네트워크 통신을 하지 않는다.

.EXAMPLE
    .\D2RLauncher.ps1                       # GUI
    .\D2RLauncher.ps1 -Launch 소서          # 한 계정 실행 (Windows Hello 확인 후, 켜져 있으면 창을 앞으로)
    .\D2RLauncher.ps1 -All                  # 꺼진 계정 모두 실행
    .\D2RLauncher.ps1 -List                 # 상태 보기
#>
[CmdletBinding()]
param(
    [string[]]$Launch,
    [switch]$All,
    [switch]$List
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

$ScriptPath = $MyInvocation.MyCommand.Path
$ScriptDir = Split-Path -Parent $ScriptPath
$DataDir = Join-Path $env:LOCALAPPDATA 'D2RLauncher'
$StorePath = Join-Path $DataDir 'accounts.json'
$RunningPath = Join-Path $DataDir 'running.json'
$LogPath = Join-Path $DataDir 'launcher.log'
$VaultPath = Join-Path $DataDir 'vault.json'                  # Hello 키로 감싼 마스터 키
$LegacyBackupPath = Join-Path $DataDir 'accounts.dpapi-backup.json'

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
$WindowSettleMs = 2000     # 실행 직후 옮긴 게임 창이 이만큼 그 자리에 머물면 위치 지정을 끝낸다
$WindowPlaceSec = 10       # 창이 보인 뒤 위치 지정에 쓰는 최대 시간
$WindowMaxMoves = 5        # 그동안 창을 옮기는 최대 횟수 (게임이 계속 되돌리면 그만둔다)

$script:GuiMode = $false
$script:Launching = $null
$script:StatusSink = $null
$script:MasterKey = $null   # Windows Hello로 푼 마스터 키. 런처가 실행 중인 동안만 메모리에 있다.
$script:DialogOwner = $null # GUI 메인 창. 메시지 상자를 이 창의 모달로 띄워 뒤의 창을 조작하지 못하게 한다.

if (-not [Environment]::Is64BitProcess) {
    throw '64비트 PowerShell에서 실행해야 합니다.'
}

Add-Type -AssemblyName System.Windows.Forms, System.Drawing, System.Security
if (-not ('D2RNative' -as [type])) {
    Add-Type -Path (Join-Path $ScriptDir 'D2RNative.cs'), (Join-Path $ScriptDir 'D2RHello.cs')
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

# 소유자 창의 모달로 띄운다. 계정 설정처럼 앞에 열린 창이 있으면 그 창을, 없으면 메인 창을
# 소유자로 쓰고, 메인 창이 트레이에 숨어 있으면 소유자 없이 띄운다.
function Show-Message([string]$Text, [string]$Buttons = 'OK', [string]$Icon = 'Information') {
    $owner = [Windows.Forms.Form]::ActiveForm
    if (-not $owner) { $owner = $script:DialogOwner }
    if ($owner -and -not $owner.IsDisposed -and $owner.Visible) {
        return [Windows.Forms.MessageBox]::Show($owner, $Text, 'D2R 런처', $Buttons, $Icon)
    }
    return [Windows.Forms.MessageBox]::Show($Text, 'D2R 런처', $Buttons, $Icon)
}

function Show-Error([string]$Message) {
    Write-Log "오류: $Message"
    [void](Show-Message $Message 'OK' 'Error')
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

# 토큰과 비밀번호는 Windows Hello로 푼 마스터 키로 암호화한다 ("hello:v1:..." 형식).
function Protect-Secret([string]$Plain) {
    if (-not $Plain) { return '' }
    if (-not $script:MasterKey) { throw '계정 정보 잠금이 해제되지 않았습니다.' }
    return [D2RHello]::Seal($script:MasterKey, $Plain)
}

function Unprotect-Secret([string]$Encrypted) {
    if (-not $Encrypted) { return '' }
    if ([D2RHello]::IsSealed($Encrypted)) {
        if (-not $script:MasterKey) { throw '계정 정보 잠금이 해제되지 않았습니다.' }
        return [D2RHello]::Open($script:MasterKey, $Encrypted)
    }
    return Unprotect-LegacySecret $Encrypted
}

# 이전 버전이 DPAPI(ConvertFrom-SecureString)로 저장한 값. 잠금 해제 후 Hello 방식으로 옮긴다.
function Unprotect-LegacySecret([string]$Encrypted) {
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
        Secret    = ''           # Windows Hello 마스터 키로 암호화된 비밀번호 또는 토큰 ("hello:v1:...")
        Region    = 'KR'
        GamePath  = ''
        ExtraArgs = ''
        WindowX   = ''           # [위치 기억]으로 저장한 게임 창 위치(화면 픽셀). 비어 있으면 게임이 정한 위치 그대로.
        WindowY   = ''
    }
}

# 계정에 기억한 창 위치. 없거나 잘못된 값이면 $null.
function Get-WindowPosition($Account) {
    $x = 0; $y = 0
    if ([int]::TryParse($Account.WindowX, [ref]$x) -and [int]::TryParse($Account.WindowY, [ref]$y)) {
        return [pscustomobject]@{ X = $x; Y = $y }
    }
    return $null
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

# ======================================================================== Windows Hello 잠금

# 예외 사슬에서 D2RHelloException을 찾는다 (.NET 메서드 예외는 PowerShell이 한 번 감싼다).
function Get-HelloError($ErrorRecord) {
    $e = $ErrorRecord.Exception
    while ($e) {
        if ($e -is [D2RHelloException]) { return $e }
        $e = $e.InnerException
    }
    return $null
}

function Read-Vault {
    if (-not (Test-Path $VaultPath)) { return $null }
    try { $v = Get-Content -Raw -Encoding UTF8 -Path $VaultPath | ConvertFrom-Json } catch { return $null }
    if ($v -and $v.PSObject.Properties['WrappedKey'] -and $v.WrappedKey) { return $v }
    return $null
}

function Save-Vault([byte[]]$Wrapped) {
    if (-not (Test-Path $DataDir)) { New-Item -ItemType Directory -Path $DataDir | Out-Null }
    $json = ConvertTo-Json -InputObject ([ordered]@{ Version = 1; Created = (Get-Date).ToString('s'); WrappedKey = [Convert]::ToBase64String($Wrapped) })
    Set-Content -Path $VaultPath -Encoding UTF8 -Value $json
}

function Test-SealedSecrets {
    return @(Get-Accounts | Where-Object { [D2RHello]::IsSealed($_.Secret) }).Count -gt 0
}

# Hello 키를 잃었을 때: 풀 수 없게 된 토큰/비밀번호만 지우고 나머지 설정은 남긴다.
function Reset-SealedSecrets {
    $accounts = Get-Accounts
    foreach ($a in $accounts) { if ([D2RHello]::IsSealed($a.Secret)) { $a.Secret = '' } }
    Save-Accounts $accounts
    if (Test-Path $VaultPath) { Remove-Item -LiteralPath $VaultPath }
    Write-Log 'Hello 키를 쓸 수 없어 저장된 토큰/비밀번호를 초기화함'
}

function New-Vault([IntPtr]$Owner) {
    $answer = Show-Message (
        "계정 정보를 Windows Hello로 보호하는 키를 만듭니다.`n`n" +
        "이어서 뜨는 'Windows 보안' 창에서 PIN 또는 지문으로 확인하세요.`n" +
        "키는 처음 한 번만 만들고, 이후에는 런처를 열 때 한 번씩 확인합니다.") 'OKCancel' 'Information'
    if ($answer -ne 'OK') { throw (New-Object OperationCanceledException) }
    try {
        [D2RHello]::CreateKey($Owner, 'D2R 런처: 계정 정보를 보호할 키를 만듭니다.')
    } catch {
        $he = Get-HelloError $_
        if ($he -and $he.Cancelled) { throw (New-Object OperationCanceledException) }
        throw
    }
    $master = [D2RHello]::NewMasterKey()
    Save-Vault ([D2RHello]::Wrap($master))
    Write-Log 'Windows Hello 키와 마스터 키를 새로 만듦'
    return , $master
}

function Get-LegacyAccounts($Accounts) {
    return @($Accounts | Where-Object { $_.Secret -and -not [D2RHello]::IsSealed($_.Secret) })
}

# 이전 버전의 DPAPI 값을 Hello 방식으로 옮긴다. 원래 파일은 백업으로 남겨 둔다.
function Convert-LegacySecrets {
    $accounts = Get-Accounts
    $legacy = @(Get-LegacyAccounts $accounts)
    if ($legacy.Count -eq 0) { return }
    if (-not (Test-Path $LegacyBackupPath)) { Copy-Item -LiteralPath $StorePath -Destination $LegacyBackupPath }
    $moved = 0
    $failed = @()
    foreach ($a in $legacy) {
        try {
            $plain = Unprotect-LegacySecret $a.Secret
            $a.Secret = [D2RHello]::Seal($script:MasterKey, $plain)
            $plain = $null
            $moved++
        } catch {
            $failed += $a.Name
            Write-Log "$($a.Name) : 이전 방식의 토큰/비밀번호를 옮기지 못함 - $($_.Exception.Message)"
        }
    }
    if ($moved -gt 0) {
        Save-Accounts $accounts
        Write-Info "계정 $moved 개의 토큰/비밀번호를 Windows Hello 보호로 옮겼습니다."
    }
    if ($failed.Count -gt 0) {
        [void](Show-Message ("다음 계정의 토큰/비밀번호를 옮기지 못했습니다: $($failed -join ', ')`n`n" +
                "[계정 설정]에서 토큰이나 비밀번호를 다시 입력해 저장하세요.") 'OK' 'Warning')
    }
}

# 런처를 열 때 한 번 호출한다. Windows Hello 확인으로 마스터 키를 풀어 메모리에 둔다.
# 사용자가 취소하면 OperationCanceledException을 던진다.
function Unlock-Vault([IntPtr]$Owner) {
    if ($script:MasterKey) { return }
    $reason = [D2RHello]::UnavailableReason()
    if ($reason) { throw "Windows Hello를 사용할 수 없어 런처를 열 수 없습니다.`n`n$reason" }

    $vault = Read-Vault
    $state = [D2RHello]::KeyState()   # 1 = 정상, 0 = 없음, -1 = 조건 불만족, -2 = vault.json과 맞지 않음(아래에서 판정)
    if ($vault -and $state -eq 1) {
        $wrapped = $null
        try {
            $wrapped = [Convert]::FromBase64String($vault.WrappedKey)
        } catch {
            Write-Log "vault.json의 키 값이 손상됨: $($_.Exception.Message)"
            $state = -2
        }
        while ($wrapped -and -not $script:MasterKey) {
            try {
                $script:MasterKey = [D2RHello]::Unwrap($wrapped, $Owner, 'D2R 런처: 저장된 계정 정보를 엽니다.')
            } catch {
                $he = Get-HelloError $_
                if ($he -and $he.Cancelled) {
                    $answer = Show-Message 'Windows Hello 확인이 취소되었습니다. 다시 시도할까요?' 'RetryCancel' 'Question'
                    if ($answer -ne 'Retry') { throw (New-Object OperationCanceledException) }
                } elseif ($he -and $he.NoKey) {
                    $state = 0
                    break
                } elseif ($he -and $he.BadData) {
                    Write-Log 'vault.json의 키를 현재 Hello 키로 풀 수 없음'
                    $state = -2
                    break
                } else {
                    throw
                }
            }
        }
        if ($script:MasterKey -and $script:MasterKey.Length -ne 32) {
            Write-Log "vault.json에서 푼 키의 길이가 맞지 않음 ($($script:MasterKey.Length))"
            Lock-Vault
            $state = -2
        }
        if ($script:MasterKey) {
            Write-Log 'Windows Hello로 잠금 해제'
            # 새 방식으로 잠금 해제가 성공했고 옮기지 못한 값도 없으면 이전 방식 백업은 더 필요 없다.
            if ((Test-Path $LegacyBackupPath) -and @(Get-LegacyAccounts (Get-Accounts)).Count -eq 0) {
                Remove-Item -LiteralPath $LegacyBackupPath
                Write-Log '이전 방식(DPAPI) 백업 파일 삭제'
            }
        }
    }

    if (-not $script:MasterKey) {
        if (($vault -and $state -ne 1) -or (Test-SealedSecrets)) {
            $answer = Show-Message (
                "Windows Hello 키를 찾을 수 없거나 사용할 수 없습니다.`n" +
                "Windows Hello PIN을 재설정했거나 Windows를 다시 설치했을 때, 또는 키 파일이 손상되었을 때 생길 수 있습니다.`n" +
                "키 파일: $VaultPath`n`n" +
                "저장된 토큰과 비밀번호를 지우고 새 키를 만들까요?`n" +
                "(계정 이름, 서버, 게임 폴더 설정은 그대로 남습니다.)") 'YesNo' 'Warning'
            if ($answer -ne 'Yes') { throw (New-Object OperationCanceledException) }
            Reset-SealedSecrets
        }
        $script:MasterKey = New-Vault $Owner
    }
    Convert-LegacySecrets
}

function Lock-Vault {
    if ($script:MasterKey) { [Array]::Clear($script:MasterKey, 0, $script:MasterKey.Length) }
    $script:MasterKey = $null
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
        $position = Get-WindowPosition $Account
        $posDone = -not $position
        $posSince = $null   # 창이 기억한 위치에 자리 잡은 시각. 게임이 창을 다시 옮기면 처음부터 센다.
        $posStart = $null   # 창이 처음 보인 시각
        $posMoves = 0
        $lastNote = $null
        $slot = [Math]::Max(0, $Accounts.IndexOf($Account))   # 기억한 위치에 모니터가 없을 때 왼쪽 위에서 어긋나게 놓을 자리
        $deadline = [DateTime]::UtcNow.AddSeconds($LaunchTimeoutSec)
        while (-not ($guardDone -and $titleDone -and $posDone)) {
            if ($process.HasExited) { throw "$name : 게임이 곧바로 종료되었습니다. (종료 코드 $($process.ExitCode))" }
            if (-not $guardDone) {
                $err = $null
                $r = [D2RNative]::CloseInstanceGuard($process.Id, [ref]$err)
                if ($r -eq 1) { $guardDone = $true }
                elseif ($r -lt 0) { $guardDone = $true; Write-Info "$name : 단일 실행 핸들 해제 실패 - 다른 계정을 더 켤 수 없을 수 있습니다. ($err)" }
            }
            if (-not $titleDone) { $titleDone = [D2RNative]::SetMainWindowTitle($process.Id, $title) }
            if (-not $posDone) {
                # 게임이 창을 띄운 직후 스스로 위치를 다시 잡을 수 있어, 옮긴 뒤 잠시 그 자리에 머무는지 확인한다.
                # 게임이나 Windows가 위치를 고정하면(전체 화면 등) 끝없이 옮기게 되므로 횟수와 시간을 제한한다.
                $note = $null; $fallback = $false
                $r = [D2RNative]::PlaceMainWindow($process.Id, $position.X, $position.Y, $false, $slot, [ref]$note, [ref]$fallback)
                if ($note -and $note -ne $lastNote) { $lastNote = $note; Write-Info "$name : $note" }
                if ($r -ne 0 -and -not $posStart) { $posStart = [DateTime]::UtcNow }
                if ($r -eq 1) {
                    if (-not $posSince) { $posSince = [DateTime]::UtcNow }
                    elseif (([DateTime]::UtcNow - $posSince).TotalMilliseconds -ge $WindowSettleMs) { $posDone = $true }
                } elseif ($r -eq 2) {
                    $posSince = $null
                    $posMoves++
                } elseif ($r -lt 0) {
                    $posDone = $true   # 사유는 위에서 알렸다.
                }
                if (-not $posDone -and $posStart -and
                    ($posMoves -gt $WindowMaxMoves -or ([DateTime]::UtcNow - $posStart).TotalSeconds -ge $WindowPlaceSec)) {
                    $posDone = $true
                    Write-Info "$name : 게임이 창 위치를 바꾸거나 이동을 받아들이지 않아 위치 지정을 그만둡니다. (전체 화면이면 창 모드에서 쓰세요)"
                }
            }
            if ([DateTime]::UtcNow -gt $deadline) {
                Write-Info "$name : 시간 안에 창이 뜨지 않았습니다. (핸들 해제: $guardDone, 창 제목: $titleDone, 창 위치: $posDone)"
                break
            }
            Wait-Step 300
        }
        if ($guardDone -and $titleDone -and $posDone) { Write-Info "$name : 실행 완료" }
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

# ======================================================================== 창 위치
# 실행 중인 게임 창 전체에 한 번에 적용한다. 위치는 계정별로 accounts.json에 저장하고,
# 다음에 그 계정을 실행할 때 창이 뜨면 그 자리로 옮긴다. 계정 설정 창과 어긋나지 않도록 매번 저장된 목록을 다시 읽는다.

# 실행 중인 창들의 위치를 기억한다. 꺼져 있는 계정의 기억은 그대로 둔다.
function Save-WindowPositions {
    $accounts = Get-Accounts
    $running = (Get-Status $accounts).Running
    if ($running.Count -eq 0) { Write-Info '실행 중인 게임이 없습니다.'; return }
    $saved = @(); $minMax = @(); $noWindow = @()
    foreach ($a in $accounts) {
        if (-not $running.ContainsKey($a.Name)) { continue }
        $x = 0; $y = 0
        $r = [D2RNative]::MainWindowPosition($running[$a.Name], [ref]$x, [ref]$y)
        if ($r -eq 1) {
            $a.WindowX = [string]$x
            $a.WindowY = [string]$y
            $saved += "$($a.Name) ($x, $y)"
        } elseif ($r -lt 0) {
            $minMax += $a.Name
        } else {
            $noWindow += $a.Name   # 방금 종료되었거나 창이 아직 없다.
        }
    }
    if ($saved.Count -gt 0) { Save-Accounts $accounts }
    $parts = @($(if ($saved.Count -gt 0) { "창 위치를 기억했습니다: $($saved -join ', ')" } else { '기억한 창 위치가 없습니다.' }))
    if ($minMax.Count -gt 0) { $parts += "최소화·최대화되어 건너뜀: $($minMax -join ', ')" }
    if ($noWindow.Count -gt 0) { $parts += "창을 찾지 못해 건너뜀: $($noWindow -join ', ')" }
    Write-Info ($parts -join ' / ')
}

# 실행 중인 창들을 기억한 위치로 옮긴다. 그 위치에 모니터가 없으면 메인 모니터 왼쪽 위로 옮긴다.
function Restore-WindowPositions {
    $accounts = Get-Accounts
    $running = (Get-Status $accounts).Running
    if ($running.Count -eq 0) { Write-Info '실행 중인 게임이 없습니다.'; return }
    $moved = @(); $fallbacks = @(); $missing = @(); $failed = @()
    for ($i = 0; $i -lt $accounts.Count; $i++) {
        $a = $accounts[$i]
        if (-not $running.ContainsKey($a.Name)) { continue }
        $position = Get-WindowPosition $a
        if (-not $position) { $missing += $a.Name; continue }
        $note = $null; $fallback = $false
        $r = [D2RNative]::PlaceMainWindow($running[$a.Name], $position.X, $position.Y, $false, $i, [ref]$note, [ref]$fallback)
        if ($note) { Write-Log "$($a.Name) : $note" }
        if ($r -eq 0) { $note = '창을 찾지 못함' }
        if ($r -gt 0 -and $fallback) { $fallbacks += $a.Name }
        elseif ($r -gt 0) { $moved += $a.Name }
        else { $failed += "$($a.Name) - $note" }
    }
    $parts = @()
    if ($moved.Count -gt 0) { $parts += "기억한 위치로 옮겼습니다: $($moved -join ', ')" }
    if ($fallbacks.Count -gt 0) { $parts += "기억한 위치에 모니터가 없어 메인 모니터 왼쪽 위로 옮김: $($fallbacks -join ', ')" }
    if ($missing.Count -gt 0) { $parts += "기억한 위치 없음: $($missing -join ', ')" }
    if ($failed.Count -gt 0) { $parts += "옮기지 못함: $($failed -join ', ')" }
    Write-Info ($parts -join ' / ')
}

# 기억을 모두 지우고, 실행 중인 창들을 메인 모니터 왼쪽 위에 조금씩 어긋나게 모은다.
# 모니터를 떼어 화면 밖으로 나간 창을 되찾는 데 쓴다.
function Clear-WindowPositions {
    $accounts = Get-Accounts
    $changed = $false
    foreach ($a in $accounts) {
        if ($a.WindowX -or $a.WindowY) { $a.WindowX = ''; $a.WindowY = ''; $changed = $true }
    }
    if ($changed) { Save-Accounts $accounts }
    $running = (Get-Status $accounts).Running
    $moved = 0; $failed = @()
    foreach ($a in $accounts) {
        if (-not $running.ContainsKey($a.Name)) { continue }
        $note = $null; $fallback = $false
        $r = [D2RNative]::PlaceMainWindow($running[$a.Name], 0, 0, $true, $moved, [ref]$note, [ref]$fallback)   # 옮긴 창만 세어 빈자리 없이 모은다
        if ($r -eq 0) { $note = '창을 찾지 못함' }
        if ($r -gt 0) { $moved++ } else { $failed += "$($a.Name) - $note" }
    }
    $msg = '창 위치 기억을 지웠습니다.'
    if ($moved -gt 0) { $msg += " 창 $moved개를 왼쪽 위로 모았습니다." }
    if ($failed.Count -gt 0) { $msg += " 옮기지 못함: $($failed -join ', ')" }
    Write-Info $msg
}

# ======================================================================== GUI: 계정 설정

# 메인 창을 소유자로 받아 모달로 연다. 열려 있는 동안 메인 창과 트레이 메뉴는 잠긴다(호출하는 쪽에서 Busy 처리).
function Show-AccountEditor($Owner) {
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
            $answer = [Windows.Forms.MessageBox]::Show($form, "'$($a.Name)' 계정을 삭제할까요?", '계정 설정', 'YesNo', 'Question')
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
            [void][Windows.Forms.MessageBox]::Show($form,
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
                [void][Windows.Forms.MessageBox]::Show($form, "'$name' 계정을 저장했습니다.", '계정 설정', 'OK', 'Information')
            } catch {
                [void][Windows.Forms.MessageBox]::Show($form, $_.Exception.Message, '계정 설정', 'OK', 'Warning')
            }
        })

    & $refreshList
    if ($accounts.Count -gt 0) { $listBox.SelectedIndex = 0 } else { & $newAccount }
    if ($Owner) { [void]$form.ShowDialog($Owner) } else { [void]$form.ShowDialog() }
    $form.Dispose()
}

# ======================================================================== GUI: 메인 창

function Test-Cancelled($ErrorRecord) {
    $e = $ErrorRecord.Exception
    while ($e) {
        if ($e -is [OperationCanceledException]) { return $true }
        $e = $e.InnerException
    }
    return $false
}

function Show-MainWindow {
    # 런처는 하나만 띄운다. 이미 떠 있으면(트레이 포함) 그 창을 앞으로 불러내고 끝낸다.
    $createdNew = $false
    $guiMutex = New-Object System.Threading.Mutex($true, 'Local\D2RLauncher.Gui', [ref]$createdNew)
    $showEvent = New-Object System.Threading.EventWaitHandle($false, 'AutoReset', 'Local\D2RLauncher.Show')
    if (-not $createdNew) {
        [D2RNative]::AllowAnyForeground()   # 떠 있는 런처가 창을 앞으로 가져올 수 있게
        [void]$showEvent.Set()
        $showEvent.Dispose()
        $guiMutex.Dispose()
        return
    }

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
    $script:DialogOwner = $form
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

    # 하단 버튼은 오른쪽 정렬
    $buttons = New-Object Windows.Forms.FlowLayoutPanel
    $buttons.AutoSize = $true
    $buttons.Anchor = 'Right'
    $buttons.Margin = New-Object Windows.Forms.Padding(0, 12, 0, 0)
    $btnAll = New-Object Windows.Forms.Button -Property @{ Text = '꺼진 계정 모두 실행'; AutoSize = $true; Height = 34 }
    $btnSettings = New-Object Windows.Forms.Button -Property @{ Text = '계정 설정'; AutoSize = $true; Height = 34 }
    $buttons.Controls.AddRange(@($btnAll, $btnSettings))
    $root.Controls.Add($buttons, 0, 1)

    # 그 아래 줄: 실행 중인 게임 창 전체의 위치
    $windowButtons = New-Object Windows.Forms.FlowLayoutPanel
    $windowButtons.AutoSize = $true
    $windowButtons.Anchor = 'Right'
    $windowButtons.Margin = New-Object Windows.Forms.Padding(0, 4, 0, 0)
    $btnSavePos = New-Object Windows.Forms.Button -Property @{ Text = '위치 기억'; AutoSize = $true; Height = 34 }
    $btnRestorePos = New-Object Windows.Forms.Button -Property @{ Text = '기억한 위치로'; AutoSize = $true; Height = 34 }
    $btnClearPos = New-Object Windows.Forms.Button -Property @{ Text = '기억 지우기'; AutoSize = $true; Height = 34 }
    $windowButtons.Controls.AddRange(@($btnSavePos, $btnRestorePos, $btnClearPos))
    $root.Controls.Add($windowButtons, 0, 2)
    $tips = New-Object Windows.Forms.ToolTip
    $tips.SetToolTip($btnSavePos, '실행 중인 게임 창들의 지금 위치를 기억합니다. 다음에 실행하면 그 자리에 띄웁니다.')
    $tips.SetToolTip($btnRestorePos, '실행 중인 게임 창들을 기억한 위치로 옮깁니다.')
    $tips.SetToolTip($btnClearPos, '기억한 위치를 모두 지우고, 실행 중인 게임 창들을 메인 모니터 왼쪽 위로 모읍니다. 화면 밖으로 나간 창을 찾을 때 쓰세요.')

    $lblMessage = New-Object Windows.Forms.Label -Property @{ AutoSize = $true; ForeColor = [Drawing.Color]::DimGray; MaximumSize = (New-Object Drawing.Size(520, 0)); Margin = (New-Object Windows.Forms.Padding(3, 10, 3, 0)) }
    $root.Controls.Add($lblMessage, 0, 3)
    $script:StatusSink = { param($m) $lblMessage.Text = $m; [Windows.Forms.Application]::DoEvents() }.GetNewClosure()

    $ui = @{ Accounts = $null; Rows = @{}; Busy = $true; Refreshing = $false; Unknown = $null; Exiting = $false; TrayHintShown = $false }

    # 트레이 아이콘: 창을 닫아도 런처는 트레이에서 계속 실행되어 Windows Hello 확인 상태를 유지한다.
    $tray = New-Object Windows.Forms.NotifyIcon
    $tray.Icon = $(if ($form.Icon) { $form.Icon } else { [Drawing.SystemIcons]::Application })
    $tray.Text = 'D2R 런처'
    $menu = New-Object Windows.Forms.ContextMenuStrip
    $menu.Font = New-Object Drawing.Font('Malgun Gothic', 9.5)
    $menuBoldFont = New-Object Drawing.Font($menu.Font, [Drawing.FontStyle]::Bold)
    $tray.ContextMenuStrip = $menu

    $showForm = {
        $form.Show()
        if ($form.WindowState -eq 'Minimized') { $form.WindowState = 'Normal' }
        $form.Activate()
    }

    $exitApp = {
        if ($ui.Busy -and $script:MasterKey) {
            [void](Show-Message '계정 실행이나 계정 설정이 진행 중입니다. 끝난 뒤에 종료하세요.')
            return
        }
        $ui.Exiting = $true
        $form.Close()
    }

    $invokeSafe = {
        param([scriptblock]$Action)
        if ($ui.Busy) { return }
        $ui.Busy = $true
        & $refreshStatus
        try { & $Action } catch { Show-Error $_.Exception.Message } finally { $ui.Busy = $false; & $refreshStatus }
    }

    $startByName = {
        param([string]$Name)
        & $invokeSafe { [void](Start-Account $ui.Accounts (Find-Account $ui.Accounts $Name)) }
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
                        # 계정 설정 창과 어긋나지 않도록 저장된 목록을 다시 읽어 그 계정만 바꾼다.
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
            $btnStart.Add_Click({ & $startByName $this.Tag })
            $btnStop.Add_Click({
                    $n = $this.Tag
                    $answer = Show-Message "'$n' 게임을 종료할까요?" 'YesNo' 'Question'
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
                if (-not $row) { continue }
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
            $btnSavePos.Enabled = -not $ui.Busy -and $status.Running.Count -gt 0
            $btnRestorePos.Enabled = -not $ui.Busy -and $status.Running.Count -gt 0
            $btnClearPos.Enabled = -not $ui.Busy
            $tray.Text = "D2R 런처 - 실행 중 $($status.Running.Count)/$($ui.Accounts.Count)"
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

    # 트레이 메뉴는 열 때마다 현재 상태로 다시 만든다.
    $menu.Add_Opening({
            param($sender, $e)
            foreach ($old in @($menu.Items)) { $old.Dispose() }
            $menu.Items.Clear()
            $open = New-Object Windows.Forms.ToolStripMenuItem('열기')
            $open.Font = $menuBoldFont
            $open.Add_Click({ & $showForm })
            [void]$menu.Items.Add($open)
            [void]$menu.Items.Add((New-Object Windows.Forms.ToolStripSeparator))
            if ($script:MasterKey -and $ui.Accounts) {
                $status = Get-Status $ui.Accounts
                foreach ($a in $ui.Accounts) {
                    $running = $status.Running.ContainsKey($a.Name)
                    $item = New-Object Windows.Forms.ToolStripMenuItem($(if ($running) { "● $($a.Name)  (보기)" } else { "○ $($a.Name)  (실행)" }))
                    $item.Tag = $a.Name
                    $item.Enabled = -not $ui.Busy
                    $item.Add_Click({ & $startByName $this.Tag })
                    [void]$menu.Items.Add($item)
                }
                $all = New-Object Windows.Forms.ToolStripMenuItem('꺼진 계정 모두 실행')
                $all.Enabled = -not $ui.Busy -and $ui.Accounts.Count -gt 0
                $all.Add_Click({ & $invokeSafe { Start-OfflineAccounts $ui.Accounts } })
                [void]$menu.Items.Add($all)
                [void]$menu.Items.Add((New-Object Windows.Forms.ToolStripSeparator))
            }
            $quit = New-Object Windows.Forms.ToolStripMenuItem('종료')
            $quit.Enabled = -not $ui.Busy   # 계정 실행·계정 설정 중에는 끌 수 없다
            $quit.Add_Click({ & $exitApp })
            [void]$menu.Items.Add($quit)
            $e.Cancel = $false
        })
    $tray.Add_MouseClick({
            param($sender, $e)
            if ($e.Button -eq [Windows.Forms.MouseButtons]::Left) { & $showForm }
        })

    $btnAll.Add_Click({ & $invokeSafe { Start-OfflineAccounts $ui.Accounts } })
    # 기억한 위치는 다음 실행에 쓰이므로, 바꾼 뒤에는 저장된 목록을 다시 읽어 둔다.
    $btnSavePos.Add_Click({ & $invokeSafe { Save-WindowPositions; $ui.Accounts = Get-Accounts } })
    $btnRestorePos.Add_Click({ & $invokeSafe { Restore-WindowPositions } })
    $btnClearPos.Add_Click({
            if ($ui.Busy) { return }
            $ui.Busy = $true   # 확인 창이 떠 있는 동안 트레이 메뉴의 실행·종료를 막는다
            & $refreshStatus
            try {
                $answer = Show-Message '기억한 창 위치를 모두 지우고, 실행 중인 게임 창을 메인 모니터 왼쪽 위로 모을까요?' 'YesNo' 'Question'
            } finally {
                $ui.Busy = $false
                & $refreshStatus
            }
            if ($answer -eq 'Yes') { & $invokeSafe { Clear-WindowPositions; $ui.Accounts = Get-Accounts } }
        })
    $btnSettings.Add_Click({
            if ($ui.Busy) { return }
            $ui.Busy = $true   # 설정 창이 열려 있는 동안 트레이 메뉴의 실행·종료도 막는다
            & $refreshStatus
            try {
                Show-AccountEditor $form
            } catch {
                Show-Error $_.Exception.Message
            } finally {
                $ui.Busy = $false
                & $buildRows
                & $refreshStatus
            }
        })

    $timer = New-Object Windows.Forms.Timer
    $timer.Interval = 2000
    $timer.Add_Tick({ & $refreshStatus })

    # 런처를 다시 실행하면(이미 떠 있을 때) 이 창을 불러낸다.
    $showTimer = New-Object Windows.Forms.Timer
    $showTimer.Interval = 300
    $showTimer.Add_Tick({ if ($showEvent.WaitOne(0)) { & $showForm } })

    $form.Add_Shown({
            & $buildRows
            & $refreshStatus
            $form.Refresh()
            # 처음 열 때 한 번 Windows Hello로 확인한다.
            try {
                Unlock-Vault $form.Handle
            } catch {
                if (-not (Test-Cancelled $_)) { Show-Error $_.Exception.Message }
                $ui.Exiting = $true
                $form.Close()
                return
            }
            # 잠금 해제 중에 값이 옮겨지거나 초기화되었을 수 있으므로 계정 목록을 다시 읽는다.
            & $buildRows
            $ui.Busy = $false
            $tray.Visible = $true
            $timer.Start()
            $showTimer.Start()
            & $refreshStatus
            $form.Activate()
            if ($ui.Accounts.Count -eq 0) { $btnSettings.PerformClick() }
        })

    # 닫기(X)는 트레이로 숨기기. 완전히 끄는 것은 트레이 메뉴의 [종료].
    $form.Add_FormClosing({
            param($sender, $e)
            if (-not $ui.Exiting -and $tray.Visible -and $e.CloseReason -eq [Windows.Forms.CloseReason]::UserClosing) {
                $e.Cancel = $true
                $form.Hide()
                if (-not $ui.TrayHintShown) {
                    $ui.TrayHintShown = $true
                    $tray.ShowBalloonTip(4000, 'D2R 런처', '트레이에서 계속 실행 중입니다. 완전히 끄려면 트레이 아이콘을 우클릭하고 [종료]를 누르세요.', [Windows.Forms.ToolTipIcon]::Info)
                }
            }
        })
    $form.Add_FormClosed({
            $timer.Stop()
            $showTimer.Stop()
            $tray.Visible = $false
            Lock-Vault
        })

    try {
        [Windows.Forms.Application]::Run($form)
    } finally {
        Lock-Vault
        $script:DialogOwner = $null
        $tray.Dispose()
        $menu.Dispose()
        $menuBoldFont.Dispose()
        $tips.Dispose()
        $timer.Dispose()
        $showTimer.Dispose()
        $form.Dispose()
        $showEvent.Dispose()
        $guiMutex.ReleaseMutex()
        $guiMutex.Dispose()
    }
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
    } elseif ($Launch -or $All) {
        # 명령줄 실행은 매번 Windows Hello로 확인한다.
        $accounts = Get-Accounts
        $targets = @()
        if (-not $All) {
            foreach ($n in $Launch) {
                $a = Find-Account $accounts $n
                if (-not $a) { throw "'$n' 계정이 없습니다. 등록된 계정: $((@($accounts | ForEach-Object { $_.Name })) -join ', ')" }
                $targets += $a
            }
        }
        # 실제로 켤 계정이 있을 때만 Windows Hello로 확인한다. 이미 켜진 계정은 창만 앞으로 가져온다.
        $running = (Get-Status $accounts).Running
        $pending = $(if ($All) { @($accounts | Where-Object { -not $running.ContainsKey($_.Name) }) } else { @($targets | Where-Object { -not $running.ContainsKey($_.Name) }) })
        if ($pending.Count -eq 0) {
            if ($All) { Write-Info '모든 계정이 이미 실행 중입니다.' }
            else { foreach ($t in $targets) { [void](Start-Account $accounts $t) } }
            return
        }
        Unlock-Vault ([IntPtr]::Zero)
        try {
            $accounts = Get-Accounts   # 잠금 해제 중에 이전 방식 값이 옮겨졌을 수 있다.
            if ($All) {
                Start-OfflineAccounts $accounts
            } else {
                foreach ($t in $targets) { [void](Start-Account $accounts (Find-Account $accounts $t.Name)) }
            }
        } finally {
            Lock-Vault
        }
    } else {
        Show-MainWindow
    }
} catch {
    if (-not (Test-Cancelled $_)) { Show-Error $_.Exception.Message }
    exit 1
}
