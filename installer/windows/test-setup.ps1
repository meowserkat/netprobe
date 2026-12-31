# Installs netprobe for real and checks it. For a throwaway computer such as a CI runner: it
# removes netprobe and its data. Needs PowerShell 7 and an administrator prompt.
#
#   pwsh -File installer\windows\test-setup.ps1 dist\netprobe-setup.exe
param([Parameter(Mandatory)][string]$Setup)
$ErrorActionPreference = 'Stop'
$Setup = (Resolve-Path $Setup).Path
$url = 'https://localhost:9000'
$app = 'C:\Program Files\netprobe'
$exe = "$app\netprobe.exe"
$data = 'C:\ProgramData\netprobe'
$pw = 'it''s a "new" $pass'

function Fail($m) {
    # Write-Host, because the output of a function that is part of an expression isn't shown.
    Write-Host "FAILED: $m"
    sc.exe query netprobe | Out-Host
    Get-Content "$data\netprobe.log" -ErrorAction SilentlyContinue | Out-Host
    exit 1
}
function Step($m) { "--- $m" }
function Install($password) {
    $env:NETPROBE_ADMIN_PASSWORD = $password
    $p = Start-Process -Wait -PassThru $Setup -ArgumentList '/S'
    Remove-Item Env:NETPROBE_ADMIN_PASSWORD -ErrorAction SilentlyContinue
    if ($p.ExitCode -ne 0) { Fail "setup ended with $($p.ExitCode)" }
    if ((Get-Service netprobe).Status -ne 'Running') { Fail 'service not running' }
}
function Uninstall {
    Start-Process -Wait "$app\uninstall.exe" -ArgumentList '/S', "_?=$app"
    if (Get-Service netprobe -ErrorAction SilentlyContinue) { Fail 'service still there' }
    if (Test-Path $exe) { Fail 'program still there' }
}
function Login($password) {
    $r = Invoke-WebRequest "$url/api/admin/login" -Method Post -Body @{ username = 'admin'; password = $password } -SkipCertificateCheck -SkipHttpErrorCheck
    $r.StatusCode
}
function Results($password) {
    $auth = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("admin:$password"))
    @(Invoke-RestMethod "$url/api/admin/results" -Headers @{ Authorization = "Basic $auth" } -SkipCertificateCheck | ForEach-Object { $_ }).Count
}
function Sids($path) {
    (Get-Acl -LiteralPath $path).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]).IdentityReference.Value | Sort-Object -Unique
}

Step 'an administrator''s data folder with a file from another user is not used'
New-Item -ItemType Directory $data | Out-Null
'planted' | Out-File "$data\admin-password"
icacls $data /setowner '*S-1-5-32-544' | Out-Null
icacls "$data\admin-password" /setowner Guest | Out-Null
Install $pw
if (-not (Test-Path 'C:\ProgramData\netprobe-other-user-*')) { Fail 'folder with a planted file not set aside' }
if ((Login $pw) -ne 200) { Fail 'password from setup does not work' }
Uninstall
Remove-Item -Recurse -Force $data, 'C:\ProgramData\netprobe-other-user-*'

Step 'a data folder planted by another user is not used'
New-Item -ItemType Directory $data | Out-Null
'planted' | Out-File "$data\admin-password"
icacls $data /setowner Guest | Out-Null
Install $pw
if (-not (Test-Path 'C:\ProgramData\netprobe-other-user-*')) { Fail 'planted folder not set aside' }
if ((Login $pw) -ne 200) { Fail 'password from setup does not work' }
if ((Login 'wrong') -ne 401) { Fail 'wrong password accepted' }

Step 'service'
$s = Get-CimInstance Win32_Service -Filter "Name='netprobe'"
"$($s.PathName) | $($s.StartMode) | $($s.StartName)"
if ($s.StartMode -ne 'Auto') { Fail 'does not start with Windows' }
if ($s.StartName -ne 'NT SERVICE\netprobe') { Fail 'wrong account' }
if (-not (Get-NetFirewallRule -DisplayName netprobe)) { Fail 'no firewall rule' }

Step 'only the service, Windows and administrators can open the data'
Invoke-RestMethod "$url/api/results?down=100&up=50&ping=1" -Method Post -SkipCertificateCheck | Out-Null
$service = ([Security.Principal.NTAccount]'NT SERVICE\netprobe').Translate([Security.Principal.SecurityIdentifier]).Value
foreach ($f in @($data) + (Get-ChildItem $data).FullName) {
    $sids = Sids $f
    "$f : $($sids -join ', ')"
    if ($sids | Where-Object { $_ -notin 'S-1-5-18', 'S-1-5-32-544', $service }) { Fail "others can open $f" }
}
if ((Get-Content "$data\admin-password") -notlike 'scrypt$*') { Fail 'password hash' }
if ((Get-Content "$data\results.enc" -Raw) -match '"ip"') { Fail 'results not encrypted' }

Step 'certificate'
$tcp = [Net.Sockets.TcpClient]::new('localhost', 9000)
$ssl = [Net.Security.SslStream]::new($tcp.GetStream(), $false, { $true })
$ssl.AuthenticateAsClient('localhost')
$c = [Security.Cryptography.X509Certificates.X509Certificate2]$ssl.RemoteCertificate
$tcp.Close()
"$($c.Subject): $($c.NotBefore) - $($c.NotAfter)"
if (($c.NotAfter - $c.NotBefore).TotalSeconds -ne 47 * 86400 - 1) { Fail 'certificate is not valid for 47 days' }

Step 'packet loss echo and the page'
& $exe client localhost --count 20
if ((Invoke-WebRequest "$url/" -SkipCertificateCheck).Content -match '"/admin"') { Fail 'page links to the admin page' }

Step 'restarts after a crash'
Stop-Process -Force -Id (Get-CimInstance Win32_Service -Filter "Name='netprobe'").ProcessId
Start-Sleep 9
if ((Get-Service netprobe).Status -ne 'Running') { Fail 'not restarted' }

Step 'update keeps password and results'
Install 'not this one'
if ((Login $pw) -ne 200) { Fail 'password lost' }
if ((Results $pw) -ne 1) { Fail 'result lost' }

Step 'new password while running'
& $exe reset-password --password 'another password'
if ((Login 'another password') -ne 200) { Fail 'new password does not work' }
if ((Login $pw) -ne 401) { Fail 'old password still works' }

Step 'uninstall keeps the data; installing again without a password uses it'
Uninstall
if (Get-NetFirewallRule -DisplayName netprobe -ErrorAction SilentlyContinue) { Fail 'firewall rule still there' }
Install $null
if ((Login 'another password') -ne 200) { Fail 'password lost' }
Uninstall
Remove-Item -Recurse -Force $data

Step 'first install without a password: nobody can sign in'
Install $null
if ((Login '') -ne 403) { Fail 'sign-in without a password' }
Uninstall
Remove-Item -Recurse -Force $data, 'C:\ProgramData\netprobe-other-user-*'

Step 'the setup window asks for the password, and refuses one that is too short'
Add-Type -Namespace Win -Name Api -MemberDefinition @'
[DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr FindWindowEx(IntPtr parent, IntPtr after, string cls, string title);
[DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr SendMessage(IntPtr h, uint msg, IntPtr w, string l);
[DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h, uint msg, IntPtr w, IntPtr l);
[DllImport("user32.dll")] public static extern int GetWindowThreadProcessId(IntPtr h, out int pid);
'@
$zero = [IntPtr]::Zero
function Windows($parent, $class) {
    $w = [Win.Api]::FindWindowEx($parent, $zero, $class, [NullString]::Value)
    while ($w -ne $zero) { $w; $w = [Win.Api]::FindWindowEx($parent, $w, $class, [NullString]::Value) }
}
function Dialogs { Windows $zero '#32770' | Where-Object { $id = 0; [void][Win.Api]::GetWindowThreadProcessId($_, [ref]$id); $id -eq $gui.Id } }
function Edits { Windows $main '#32770' | ForEach-Object { Windows $_ 'Edit' } }
function WaitFor($what, $check) {
    for ($i = 0; $i -lt 120; $i++) { $r = @(& $check); if ($r) { return $r }; Start-Sleep -Milliseconds 500 }
    Fail "waited too long for $what"
}
function PressNext { [void][Win.Api]::PostMessage($main, 0x111, [IntPtr]1, $zero) }
function CloseBox($window) { [void][Win.Api]::PostMessage($window, 0x10, $zero, $zero) }
function TypePassword($text) { Edits | ForEach-Object { [void][Win.Api]::SendMessage($_, 0xC, $zero, $text) } }

$gui = Start-Process -PassThru $Setup
$main = (WaitFor 'the setup window' { Dialogs })[0]
Start-Sleep 1
PressNext
if ((WaitFor 'the password page' { Edits }).Count -ne 2) { Fail 'expected two password fields' }
TypePassword 'short'
PressNext
Write-Host 'password page: ok'
$box = (WaitFor 'the message about a short password' { Dialogs | Where-Object { $_ -ne $main } })[0]
CloseBox $box
Write-Host 'short password refused: ok'
Start-Sleep 1
TypePassword 'typed password'
PressNext
WaitFor 'the service' { (Get-Service netprobe -ErrorAction SilentlyContinue).Status -eq 'Running' } | Out-Null
Start-Sleep 3
if ((Login 'typed password') -ne 200) { Fail 'password typed in setup does not work' }
Stop-Process $gui # on its last page, which would open the browser

Step 'deleting the data does not follow a link'
$outside = New-Item -ItemType Directory "$env:TEMP\netprobe-outside"
'keep' | Out-File "$outside\keep.txt"
& $exe service stop
New-Item -ItemType Junction "$data\link" -Target $outside | Out-Null
& $exe service remove-data
if ($LASTEXITCODE -ne 0 -or (Test-Path $data)) { Fail 'data not deleted' }
if (-not (Test-Path "$outside\keep.txt")) { Fail 'deleted a file outside the data folder' }
Uninstall
Remove-Item -Recurse -Force $outside
'All setup checks passed.'
