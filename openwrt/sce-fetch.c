// HTTPS downloads and HTTP loopback probes for the OpenWrt updater.
// No shell configuration, netrc, or curlrc is parsed.
#include <curl/curl.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static long number(const char *s) {
    char *end;
    errno = 0;
    long n = strtol(s, &end, 10);
    if (errno || s == end || *end || n < 0)
        return -1;
    return n;
}

#define SET(opt, val) do { rc = curl_easy_setopt(easy, CURLOPT_##opt, val); if (rc) goto done; } while (0)

int main(int argc, char **argv) {
    const int download = argc == 6 && !strcmp(argv[1], "release");
    const int version = argc == 3 && !strcmp(argv[1], "version");
    const int health = argc == 3 && !strcmp(argv[1], "health");
    if (!download && !version && !health)
        return 2;
    // Require an explicit scheme. libcurl enforces the protocol at transfer
    // time, including every redirect, using the allowlists below.
    const char *scheme = download ? "https://" : "http://";
    if (strstr(argv[2], scheme) != argv[2])
        return 2;
    const long timeout = download ? number(argv[3]) : 3;
    const long limit = download ? number(argv[4]) : 0;
    if (timeout < 1 || limit < 0)
        return 2;

    if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK)
        return 1;
    CURL *easy = curl_easy_init();
    if (!easy)
        return 1;
    CURLcode rc;
    struct curl_slist *headers = NULL;
    SET(URL, argv[2]);
    SET(FAILONERROR, 1L);
    SET(TIMEOUT, timeout);
    SET(PROTOCOLS_STR, download ? "https" : "http");
    if (download) {
        SET(CONNECTTIMEOUT, 15L);
        SET(FOLLOWLOCATION, 1L);
        SET(MAXREDIRS, 50L);
        SET(REDIR_PROTOCOLS_STR, "https");
        SET(USERAGENT, argv[5]);
        if (limit)
            SET(MAXFILESIZE_LARGE, (curl_off_t)limit);
        headers = curl_slist_append(NULL, "Accept: application/vnd.github+json");
        if (!headers) { rc = CURLE_OUT_OF_MEMORY; goto done; }
        struct curl_slist *next = curl_slist_append(headers, "X-GitHub-Api-Version: 2022-11-28");
        if (!next) { rc = CURLE_OUT_OF_MEMORY; goto done; }
        headers = next;
    } else {
        SET(NOPROXY, "*");
        if (version) {
            headers = curl_slist_append(NULL, "Origin: http://127.0.0.1");
            if (!headers) { rc = CURLE_OUT_OF_MEMORY; goto done; }
        }
    }
    if (headers)
        SET(HTTPHEADER, headers);

    // The updater owns the destination and cleanup. Never accept a path.
    SET(WRITEDATA, stdout);
    rc = curl_easy_perform(easy);
done:
    curl_easy_cleanup(easy);
    curl_slist_free_all(headers);
    if (fclose(stdout) && !rc)
        rc = CURLE_WRITE_ERROR;
    if (rc)
        fprintf(stderr, "SCE update request failed (%d): %s\n", (int)rc, curl_easy_strerror(rc));
    return rc ? 1 : 0;
}
