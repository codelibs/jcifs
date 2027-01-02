<#
.SYNOPSIS
    Builds the SMB fixture layout that the jcifs integration tests expect.

.DESCRIPTION
    Creates the same share vocabulary as build_helpers/samba/entrypoint.sh, so the
    same tests run against either backend. Intended for a GitHub Actions
    windows-latest runner (Windows Server 2025, administrator, UAC disabled) and
    for a local Windows VM.

    DFS Namespaces is a server role. On a client SKU such as Windows 11 the DFS
    section is skipped and the DFS tests skip with it.

.PARAMETER Password
    Password for the test accounts. This is a throwaway credential that is only
    valid on the machine running this script.
#>
[CmdletBinding()]
param(
    [String] $Password = 'Public-Fixture-Not-A-Secret-1!',
    [String] $Root = 'C:\smbit',
    [String] $OutsideRoot = 'C:\smbit-outside'
)

$ErrorActionPreference = 'Stop'

$testUsers = @('testuser1', 'testuser2')
$securePassword = ConvertTo-SecureString -String $Password -AsPlainText -Force

Write-Host 'Creating local test accounts'
foreach ($user in $testUsers) {
    if (-not (Get-LocalUser -Name $user -ErrorAction SilentlyContinue)) {
        New-LocalUser -Name $user -Password $securePassword -PasswordNeverExpires -AccountNeverExpires `
            -UserMayNotChangePassword -Description 'jcifs integration test account' | Out-Null
    }
}

Write-Host 'Creating share directories'
$shareNames = @('share', 'share-encrypted', 'dfs', 'dfs2', 'public', 'users', 'testuser1private', 'testuser2private', 'symlinks')
foreach ($name in $shareNames) {
    New-Item -Path (Join-Path $Root $name) -ItemType Directory -Force | Out-Null
}
New-Item -Path $OutsideRoot -ItemType Directory -Force | Out-Null

# Both accounts share the common directories.
foreach ($name in @('share', 'share-encrypted', 'dfs', 'dfs2', 'public', 'users', 'symlinks')) {
    icacls (Join-Path $Root $name) /grant 'testuser1:(OI)(CI)F' 'testuser2:(OI)(CI)F' /T /Q | Out-Null
}
icacls $OutsideRoot /grant 'testuser1:(OI)(CI)F' 'testuser2:(OI)(CI)F' /T /Q | Out-Null

# The private directories are private at the NTFS layer as well as the share
# layer, the way a real deployment would restrict them. Inheritance is turned off
# first: a grant applied with /T leaves an explicit ACE that /inheritance:r would
# not remove.
foreach ($user in $testUsers) {
    $privatePath = Join-Path $Root "${user}private"
    icacls $privatePath /inheritance:r /Q | Out-Null
    icacls $privatePath /grant 'BUILTIN\Administrators:(OI)(CI)F' 'NT AUTHORITY\SYSTEM:(OI)(CI)F' "${user}:(OI)(CI)F" /T /Q | Out-Null
}

Write-Host 'Creating the small volume'
# A share on a volume of its own, which a test can fill.
$smallPath = Join-Path $Root 'small'
$smallDisk = Join-Path $Root 'small.vhdx'
if (-not (Test-Path $smallDisk)) {
    New-Item -Path $smallPath -ItemType Directory -Force | Out-Null
    $script = Join-Path $Root 'small.diskpart'
    Set-Content -Path $script -Encoding ascii -Value @(
        "create vdisk file=`"$smallDisk`" maximum=32 type=expandable",
        'attach vdisk',
        'create partition primary',
        'format fs=ntfs quick',
        "assign mount=`"$smallPath`""
    )
    diskpart /s $script
    if ($LASTEXITCODE -ne 0) { throw "diskpart failed with $LASTEXITCODE" }
}
icacls $smallPath /grant 'testuser1:(OI)(CI)F' 'testuser2:(OI)(CI)F' /Q | Out-Null
if (-not (Get-SmbShare -Name 'small' -ErrorAction SilentlyContinue)) {
    New-SmbShare -Name 'small' -Path $smallPath -FullAccess $testUsers -EncryptData $false | Out-Null
}

Write-Host 'Creating SMB shares'
$sharedByBoth = @('share', 'dfs', 'dfs2', 'public', 'users', 'symlinks')
foreach ($name in $sharedByBoth) {
    if (-not (Get-SmbShare -Name $name -ErrorAction SilentlyContinue)) {
        New-SmbShare -Name $name -Path (Join-Path $Root $name) -FullAccess $testUsers -EncryptData $false | Out-Null
    }
}
if (-not (Get-SmbShare -Name 'share-encrypted' -ErrorAction SilentlyContinue)) {
    New-SmbShare -Name 'share-encrypted' -Path (Join-Path $Root 'share-encrypted') -FullAccess $testUsers `
        -EncryptData $true | Out-Null
}
foreach ($user in $testUsers) {
    $privateShare = "${user}private"
    if (-not (Get-SmbShare -Name $privateShare -ErrorAction SilentlyContinue)) {
        New-SmbShare -Name $privateShare -Path (Join-Path $Root $privateShare) -FullAccess $user -EncryptData $false | Out-Null
    }
}

Write-Host 'Creating the fixtures for the name-uppercasing tests'
# Accounts and shares whose names String.toUpperCase would change in a way
# Windows does not. Built from code points so that the script does not depend on
# how it is decoded.
$unicodeUsers = @(
    ('u' + [char]0x00DF + [char]0x0131 + [char]0x00B5),
    ('u' + [char]0x03C2)
)
$unicodeShares = @(
    ('stra' + [char]0x00DF + 'e'),
    ([string]([char]0x03BF) + [char]0x03B4 + [char]0x03BF + [char]0x03C2)
)
foreach ($name in $unicodeUsers) {
    if (-not (Get-LocalUser -Name $name -ErrorAction SilentlyContinue)) {
        New-LocalUser -Name $name -Password $securePassword -PasswordNeverExpires -AccountNeverExpires `
            -UserMayNotChangePassword -Description 'jcifs integration test account' | Out-Null
    }
    icacls (Join-Path $Root 'users') /grant "${name}:(OI)(CI)F" /T /Q | Out-Null
    Grant-SmbShareAccess -Name 'users' -AccountName $name -AccessRight Full -Force | Out-Null
}
foreach ($name in $unicodeShares) {
    if (-not (Get-SmbShare -Name $name -ErrorAction SilentlyContinue)) {
        New-SmbShare -Name $name -Path (Join-Path $Root 'public') -FullAccess $testUsers -EncryptData $false | Out-Null
    }
}

Write-Host 'Requiring SMB signing'
Set-SmbServerConfiguration -RequireSecuritySignature $true -Force

Write-Host 'Creating symlink fixtures'
$sharePath = Join-Path $Root 'share'
[IO.File]::WriteAllText((Join-Path $sharePath 'target.txt'), "target file contents`n")
New-Item -Path (Join-Path $sharePath 'subdir') -ItemType Directory -Force | Out-Null
[IO.File]::WriteAllText((Join-Path $sharePath 'subdir\inside.txt'), "inside subdir`n")
[IO.File]::WriteAllText((Join-Path $OutsideRoot 'outside.txt'), "outside the share`n")

$links = @(
    @{ Name = 'link-to-file'; Target = (Join-Path $sharePath 'target.txt') },
    @{ Name = 'link-to-dir'; Target = (Join-Path $sharePath 'subdir') },
    @{ Name = 'link-broken'; Target = (Join-Path $sharePath 'missing.txt') },
    @{ Name = 'link-outside'; Target = (Join-Path $OutsideRoot 'outside.txt') }
)
foreach ($link in $links) {
    $path = Join-Path $sharePath $link.Name
    if (-not (Test-Path -LiteralPath $path)) {
        New-Item -ItemType SymbolicLink -Path $path -Target $link.Target | Out-Null
    }
}
# A relative link, created from inside the directory so the target stays relative.
Push-Location $sharePath
try {
    if (-not (Test-Path -LiteralPath 'link-relative')) {
        cmd.exe /c 'mklink link-relative target.txt' | Out-Null
    }
} finally {
    Pop-Location
}

Write-Host 'Creating the fixtures for the access-reporting tests'
# Files the connecting account is granted less than the share is. The share
# grants both accounts Full, and these files inherit that, so only the explicit
# deny below tells them apart - and only the access the server computes for the
# file itself reports it.
$accessPath = Join-Path $sharePath 'access'
New-Item -Path $accessPath -ItemType Directory -Force | Out-Null
[IO.File]::WriteAllText((Join-Path $accessPath 'readable.txt'), "readable contents`n")
[IO.File]::WriteAllText((Join-Path $accessPath 'readonly.txt'), "read-only contents`n")
[IO.File]::WriteAllText((Join-Path $accessPath 'noaccess.txt'), "secret contents`n")

# Deny the one specific right, never the generic set. A deny of (R) would also
# deny ReadAttributes, and the attributes-only open that a client makes to stat
# a file would then fail - the file would stop reporting that it exists at all,
# which is a different thing from being unreadable. (RD) leaves attributes
# visible; (WD,AD) leaves reading alone.
foreach ($user in $testUsers) {
    icacls (Join-Path $accessPath 'readonly.txt') /deny "${user}:(WD,AD)" /Q | Out-Null
    icacls (Join-Path $accessPath 'noaccess.txt') /deny "${user}:(RD)" /Q | Out-Null
}

Write-Host 'Creating the fixtures for the group-expansion tests'
# A local group holding both accounts, granted read on one file so that the
# group appears in that file's DACL by name.
if (-not (Get-LocalGroup -Name 'jcifsgroup' -ErrorAction SilentlyContinue)) {
    New-LocalGroup -Name 'jcifsgroup' -Description 'jcifs integration test group' | Out-Null
}
$groupMembers = @(Get-LocalGroupMember -Group 'jcifsgroup' | ForEach-Object { $_.Name.Split('\')[-1] })
foreach ($user in $testUsers) {
    if ($groupMembers -notcontains $user) {
        Add-LocalGroupMember -Group 'jcifsgroup' -Member $user
    }
}
$groupsPath = Join-Path $sharePath 'groups'
New-Item -Path $groupsPath -ItemType Directory -Force | Out-Null
[IO.File]::WriteAllText((Join-Path $groupsPath 'group.txt'), "group contents`n")
icacls (Join-Path $groupsPath 'group.txt') /grant 'jcifsgroup:(R)' /Q | Out-Null

Write-Host 'Creating the fixtures for the link-reporting share'
$symlinkPath = Join-Path $Root 'symlinks'
[IO.File]::WriteAllText((Join-Path $symlinkPath 'target.txt'), "target file contents`n")
New-Item -Path (Join-Path $symlinkPath 'subdir') -ItemType Directory -Force | Out-Null
[IO.File]::WriteAllText((Join-Path $symlinkPath 'subdir\inside.txt'), "inside subdir`n")

# These are made with mklink from inside the directory so the targets stay
# relative. New-Item -ItemType SymbolicLink resolves a relative target to an
# absolute one, and an absolute target names a path in the server's own object
# namespace (\??\C:\...) that no client can map back to a share - so a link made
# that way can only ever be refused, never followed. Get-Item -Force rather than
# Test-Path, because Test-Path answers false for a link whose target is missing
# and the script would then try to create link-broken a second time.
Push-Location $symlinkPath
try {
    $relativeLinks = @(
        @{ Name = 'link-to-file'; Command = 'mklink link-to-file target.txt' },
        @{ Name = 'link-to-dir'; Command = 'mklink /D link-to-dir subdir' },
        @{ Name = 'link-broken'; Command = 'mklink link-broken missing.txt' }
    )
    foreach ($link in $relativeLinks) {
        if (-not (Get-Item -LiteralPath $link.Name -Force -ErrorAction SilentlyContinue)) {
            cmd.exe /c $link.Command | Out-Null
        }
    }
} finally {
    Pop-Location
}

# Absolute on purpose: the one case a resolver has to refuse rather than follow.
$outsideLink = Join-Path $symlinkPath 'link-outside'
if (-not (Get-Item -LiteralPath $outsideLink -Force -ErrorAction SilentlyContinue)) {
    New-Item -ItemType SymbolicLink -Path $outsideLink -Target (Join-Path $OutsideRoot 'outside.txt') | Out-Null
}

if (Get-Command -Name Install-WindowsFeature -ErrorAction SilentlyContinue) {
    Write-Host 'Installing the DFS Namespaces role'
    Install-WindowsFeature -Name FS-DFS-Namespace -IncludeManagementTools | Out-Null

    $dfsPath = "\\$env:COMPUTERNAME\dfs"
    if (-not (Get-DfsnRoot -Path $dfsPath -ErrorAction SilentlyContinue)) {
        New-DfsnRoot -Path $dfsPath -TargetPath $dfsPath -Type Standalone -State Online -TargetState Online | Out-Null
    }

    $dfs2Path = "\\$env:COMPUTERNAME\dfs2"
    if (-not (Get-DfsnRoot -Path $dfs2Path -ErrorAction SilentlyContinue)) {
        New-DfsnRoot -Path $dfs2Path -TargetPath $dfs2Path -Type Standalone -State Online -TargetState Online | Out-Null
    }
    if (-not (Get-DfsnFolder -Path "$dfs2Path\link" -ErrorAction SilentlyContinue)) {
        New-DfsnFolder -Path "$dfs2Path\link" -TargetPath "\\$env:COMPUTERNAME\share" -State Online -TargetState Online | Out-Null
    }

    Write-Host 'Creating DFS links'
    # "link" and "link-extra" share a prefix on purpose: unbounded prefix matching
    # in the referral code was the defect behind both #86 and #88.
    $dfsFolders = @(
        @{ Name = 'link'; Target = "\\$env:COMPUTERNAME\share" },
        @{ Name = 'link-extra'; Target = "\\$env:COMPUTERNAME\users" },
        @{ Name = 'multi'; Target = "\\$env:COMPUTERNAME\missing" },
        @{ Name = 'broken'; Target = "\\$env:COMPUTERNAME\missing" },
        @{ Name = 'interlink'; Target = $dfs2Path },
        @{ Name = 'symlinks'; Target = "\\$env:COMPUTERNAME\symlinks" }
    )
    foreach ($folder in $dfsFolders) {
        $folderPath = "$dfsPath\$($folder.Name)"
        if (-not (Get-DfsnFolder -Path $folderPath -ErrorAction SilentlyContinue)) {
            New-DfsnFolder -Path $folderPath -TargetPath $folder.Target -State Online -TargetState Online | Out-Null
        }
    }
    # A link that leads to a folder of a share rather than to its root, and one that sits in a plain directory of the
    # namespace: what delete() must not reach through.
    New-Item -Path (Join-Path $Root 'share\guarded') -ItemType Directory -Force | Out-Null
    New-Item -Path (Join-Path $Root 'dfs\nested') -ItemType Directory -Force | Out-Null
    foreach ($name in 'sublink', 'nested\inner') {
        if (-not (Get-DfsnFolder -Path "$dfsPath\$name" -ErrorAction SilentlyContinue)) {
            New-DfsnFolder -Path "$dfsPath\$name" -TargetPath "\\$env:COMPUTERNAME\share\guarded" -State Online -TargetState Online | Out-Null
        }
    }

    # A second, reachable target so "multi" exercises failover past the dead one.
    $multiPath = "$dfsPath\multi"
    $liveTarget = "\\$env:COMPUTERNAME\share"
    if (-not (Get-DfsnFolderTarget -Path $multiPath -TargetPath $liveTarget -ErrorAction SilentlyContinue)) {
        New-DfsnFolderTarget -Path $multiPath -TargetPath $liveTarget -State Online | Out-Null
    }
} else {
    Write-Warning 'Install-WindowsFeature is unavailable (client SKU); skipping DFS. The DFS tests will skip.'
}

Write-Host 'Enabling the SMB firewall rule and starting the server service'
Set-NetFirewallRule -Name FPS-SMB-In-TCP -Enabled True
Set-Service -Name LanmanServer -StartupType Automatic -Status Running

Write-Host ''
Write-Host 'NTFS permissions on the private shares:'
foreach ($user in $testUsers) {
    icacls (Join-Path $Root "${user}private") | Out-String | Write-Host
}

Write-Host 'Share permissions as configured:'
Get-SmbShare | Where-Object { $_.Name -ne 'IPC$' } | Get-SmbShareAccess |
    Format-Table -AutoSize ScaleOut, Name, AccountName, AccessControlType, AccessRight | Out-String | Write-Host

Write-Host ''
Write-Host "SMB fixtures are ready. Point the tests at JCIFS_IT_HOST=$env:COMPUTERNAME"
