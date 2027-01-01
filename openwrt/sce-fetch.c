// HTTPS downloads and HTTP loopback probes for the OpenWrt updater.
// No shell configuration, netrc, or curlrc is parsed.
#include <curl/curl.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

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
    const int download = argc == 7 && !strcmp(argv[1], "release");
    const int version = argc == 4 && !strcmp(argv[1], "version");
    const int health = argc == 4 && !strcmp(argv[1], "health");
    if (!download && !version && !health)
        return 2;
    if (download ? strncmp(argv[2], "https://", 8) : strncmp(argv[2], "http://", 7))
        return 2;
    const long timeout = download ? number(argv[4]) : 3;
    const long limit = download ? number(argv[5]) : 0;
    if (timeout < 1 || limit < 0)
        return 2;

    if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK)
        return 1;
    CURL *easy = curl_easy_init();
    if (!easy)
        return 1;
    CURLcode rc;
    FILE *out = NULL;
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
        SET(USERAGENT, argv[6]);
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

    int fd = open(argv[3], O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) { rc = CURLE_WRITE_ERROR; goto done; }
    out = fdopen(fd, "wb");
    if (!out) { close(fd); unlink(argv[3]); rc = CURLE_WRITE_ERROR; goto done; }
    SET(WRITEDATA, out);
    rc = curl_easy_perform(easy);
done:
    curl_easy_cleanup(easy);
    curl_slist_free_all(headers);
    if (out) {
        if (fclose(out) && !rc)
            rc = CURLE_WRITE_ERROR;
        if (rc)
            unlink(argv[3]);
    }
    if (rc)
        fprintf(stderr, "SCE update request failed (%d): %s\n", (int)rc, curl_easy_strerror(rc));
    return rc ? 1 : 0;
}
