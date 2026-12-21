/* SPDX-License-Identifier: Apache-2.0 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
/* Échantillon BÉNIN de test — contient des chaînes pour valider les règles SalomonREV */
const char *s1 = "UPX0 UPX1 UPX!";
const char *s2 = "YOUR FILES HAVE BEEN ENCRYPTED send bitcoin to wallet";
const char *s3 = "IsDebuggerPresent NtQueryInformationProcess timing_check";
const char *s4 = "config: http://evil.example-demo.test/gate.php panel=admin";
const char *s5 = "EICAR-TEST-STRING-DEMO";
const char *s6 = "powershell -enc SQBFAFgA IEX DownloadString";
int main(void) {
    char buf[64];
    strcpy(buf, s1);   /* CWE-120 volontaire */
    printf("%s\n%s\n", buf, s2);
    system("echo demo");  /* CWE-78 volontaire */
    return 0;
}
