// EICAR is a harmless antivirus test string, not real malware.
rule EICAR_Test_File {
  meta:
    description = "Standard EICAR antivirus test signature"
  strings:
    $test = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
  condition:
    $test
}
