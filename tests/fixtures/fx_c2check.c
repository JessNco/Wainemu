/* A C2 liveness check, the shape the test case's payload uses: GET /health, read the numeric status
   with HttpQueryInfoA(HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER), read the body and compare it
   in its own code. Reports "fx-c2check: status=<3 digits> body=<match|other>". */
#include "common.h"
#include <wininet.h>

void start(void)
{
    char body[256];
    DWORD status = 0, len = sizeof status, got = 0;
    HINTERNET net = InternetOpenA("fx-c2check/1.0", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    HINTERNET con = InternetConnectA(net, "c2.wainemu.invalid", 443, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
    HINTERNET req = HttpOpenRequestA(con, "GET", "/health", NULL, NULL, NULL, INTERNET_FLAG_SECURE, 0);
    HttpSendRequestA(req, NULL, 0, NULL, 0);
    HttpQueryInfoA(req, HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER, &status, &len, NULL);
    InternetReadFile(req, body, sizeof body - 1, &got);
    body[got] = 0;
    const char *want = "alive";
    int match = got == 5;
    for (int i = 0; match && i < 5; i++) match = body[i] == want[i];
    char msg[] = "fx-c2check: status=??? body=other";
    msg[19] = '0' + status / 100 % 10; msg[20] = '0' + status / 10 % 10; msg[21] = '0' + status % 10;
    if (match) { msg[28] = 'm'; msg[29] = 'a'; msg[30] = 't'; msg[31] = 'c'; msg[32] = 'h'; }
    report("C:\\result_c2check.txt", msg);
    ExitProcess(0);
}
