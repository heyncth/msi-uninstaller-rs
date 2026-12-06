Function RestoreFilesFromXML
{
    [void](New-PSDrive -Name HKCR -PSProvider registry -root HKEY_CLASSES_ROOT)
    if ((Test-Path -path "__MATS_DIR__\FileBackupTemplate.xml"))
    {
        `$xml =[xml] (get-content "__MATS_DIR__\FileBackupTemplate.xml")
        foreach (`$XMLItems in `$xml.FileBackup.File)
        {
            if (!(Test-Path `$XMLItems.FileBackupLocation))
            {
                if (!(Test-Path -path `$XMLItems.FileBackupLocation.Substring(0,(`$XMLItems.FileBackupLocation.LastIndexOf("\")))))
                {
                     [void](New-Item `$XMLItems.FileBackupLocation.Substring(0,(`$XMLItems.FileBackupLocation.LastIndexOf("\"))) -type directory)
                }
                Copy-Item `$XMLItems.FileDestination -Destination (`$XMLItems.FileBackupLocation) -ErrorAction SilentlyContinue
            }
        }
    }
}

Function RestoreRegistryFiles
{
    [void](New-PSDrive -Name HKCR -PSProvider registry -root HKEY_CLASSES_ROOT)
    if ((Test-Path -path "__MATS_DIR__\registryBackupTemplate.xml"))
    {
        `$xml =[xml] (get-content "__MATS_DIR__\registryBackupTemplate.xml")
        foreach (`$XMLItems in `$xml.RegistryBackup.Registry)
        {
            if (!(Test-Path `$XMLItems.RegistryHive))
            {
                New-Item -path `$XMLItems.RegistryHive -ErrorAction SilentlyContinue | Out-Null
            }
            if (`$XMLItems.RegistryType -eq "MultiString")
            {
            [string[]]`$MultiString=`$XMLItems.RegistryValue.Split(";")
            New-ItemProperty `$XMLItems.RegistryHive `$XMLItems.RegistryName -value `$MultiString -propertyType `$XMLItems.RegistryType -ErrorAction SilentlyContinue
            }
            elseif(`$XMLItems.RegistryType -eq "Binary")
            {
            [Byte[]]`$ByteArray = @()
            foreach(`$byte in `$XMLItems.RegistryValue.Split(",")){`$ByteArray += [byte]$byte}
            New-ItemProperty `$XMLItems.RegistryHive `$XMLItems.RegistryName -value `$ByteArray -propertyType `$XMLItems.RegistryType -ErrorAction SilentlyContinue
            }
            elseif(`$XMLItems.RegistryType -eq "Dword")
            {
            `$DwordValue = [Convert]::ToInt32(`$XMLItems.RegistryValue,16)
            New-ItemProperty `$XMLItems.RegistryHive `$XMLItems.RegistryName -value `$DwordValue -propertyType `$XMLItems.RegistryType -ErrorAction SilentlyContinue
            }
            else
            {
            New-ItemProperty `$XMLItems.RegistryHive `$XMLItems.RegistryName -value `$XMLItems.RegistryValue -propertyType `$XMLItems.RegistryType -ErrorAction SilentlyContinue
            }
        }
    }
}

function Test-Administrator
{
`$user = [Security.Principal.WindowsIdentity]::GetCurrent()
(New-Object Security.Principal.WindowsPrincipal `$user).IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)
}
`$UsersTemp= `$Env:temp
Copy-Item  "__MATS_DIR__\RestoreYourFilesAndRegistry.ps1" -Destination (`$UsersTemp+"\RestoreYourFilesAndRegistry.ps1") -ErrorAction SilentlyContinue
If(Test-Administrator)
{
RestoreRegistryFiles
RestoreFilesFromXML
}
else
{
cls
`$ElevatedProcess = new-object System.Diagnostics.ProcessStartInfo "PowerShell"
`$ElevatedProcess.Arguments =  (`$UsersTemp+"\RestoreYourFilesAndRegistry.ps1")
`$ElevatedProcess.Verb = "runas"
[System.Diagnostics.Process]::Start(`$ElevatedProcess)
exit
}
