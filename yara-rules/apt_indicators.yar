/*
 * APD / APT Sentinel — Real YARA Detection Rules
 * Passive static file analysis only. Never execute scanned targets.
 */

rule EICAR_Standard_Test_File
{
    meta:
        description = "Standard EICAR anti-malware test signature"
        severity = "high"
        mitre = "T1204"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*" ascii
    condition:
        $eicar
}

rule Encoded_PowerShell_Payload
{
    meta:
        description = "Detects PowerShell encoded or hidden execution cradle strings"
        severity = "high"
        mitre = "T1059.001"
    strings:
        $ps1 = "-EncodedCommand" nocase ascii
        $ps2 = "FromBase64String" nocase ascii
        $ps3 = "Invoke-Expression" nocase ascii
    condition:
        2 of them
}

rule Credential_Dumping_Utility_Strings
{
    meta:
        description = "Detects known credential access tool strings"
        severity = "critical"
        mitre = "T1003"
    strings:
        $m1 = "sekurlsa::logonpasswords" nocase ascii
        $m2 = "lsadump::sam" nocase ascii
        $m3 = "gentilkiwi" nocase ascii
    condition:
        any of them
}

rule Suspicious_WebShell_Or_ReverseShell
{
    meta:
        description = "Detects PHP/Bash reverse shell or eval execution markers"
        severity = "high"
        mitre = "T1059"
    strings:
        $s1 = "eval(base64_decode(" nocase ascii
        $s2 = "/dev/tcp/" nocase ascii
        $s3 = "nc -e /bin/sh" nocase ascii
    condition:
        any of them
}
