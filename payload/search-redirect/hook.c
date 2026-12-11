/* Experimental, offline only. ABI and offsets pinned to the inspected CRO.
 * Original code, MIT. No browser dump or Nintendo source is embedded. */
typedef unsigned int word;
typedef void (*notify_fn)(void *, void *);
typedef void *(*world_fn)(void);
typedef void (*string_fn)(void *, const char *);
typedef void (*execute_fn)(void *, void *, void *, int);
typedef void (*destroy_fn)(void *);
typedef void *(*request_url_fn)(void *);
typedef void (*url_host_fn)(void *, void *);
typedef const unsigned short *(*string_chars_fn)(void *);
typedef unsigned int (*string_length_fn)(void *);
typedef void (*set_header_fn)(void *, const char *, const char *);

/* Keep the request policy separate from the page polyfills. The latter is
 * deliberately omitted on accounts.google.com for the saved-login path. */
static const char google_ua[] =
    "Mozilla/5.0 (iPhone; CPU iPhone OS 7_0 like Mac OS X) "
    "AppleWebKit/536.26 (KHTML, like Gecko) Version/6.0 "
    "Mobile/11A465 Safari/8536.25";
static const char login_ua[] =
    "Mozilla/5.0 (iPhone; CPU iPhone OS 6_0 like Mac OS X) "
    "AppleWebKit/536.26 (KHTML, like Gecko) Version/6.0 "
    "Mobile/10A403 Safari/8536.25";

static int equals_ascii(const char *a, const char *b) {
    while (*a && *b && *a == *b) { a++; b++; }
    return *a == *b;
}

static int host_suffix(const unsigned short *host, unsigned int n,
                       const char *domain) {
    unsigned int len = 0, i;
    while (domain[len]) len++;
    if (n < len) return 0;
    for (i = 0; i < len; i++) {
        unsigned int c = host[n - len + i];
        if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
        if (c != (unsigned char)domain[i]) return 0;
    }
    return n == len || host[n - len - 1] == '.';
}

static int google_host(const unsigned short *host, unsigned int n) {
    static const char *const domains[] = {
        "google.com", "google.co.jp", "google.co.uk", "google.co.kr",
        "google.com.au", "google.de", "google.fr", "google.ca",
        "google.it", "google.es", "google.com.tw", "google.co.in"
    };
    unsigned int i;
    if (!host || n > 255) return 0;
    for (i = 0; i < sizeof(domains) / sizeof(domains[0]); i++)
        if (host_suffix(host, n, domains[i])) return 1;
    return 0;
}

void hook_header_body(void *request, const char *key, const char *value,
                      word base) {
    /* Keep the entrypoint for an exact debugger breakpoint. The URL and host
     * accessors are not called until their live ABI has been checked. */
    ((set_header_fn)(base + 0x10249))(*(void **)request, key, value);
}

static word get(const void *p, word offset) {
    return *(const word *)((const char *)p + offset);
}

/* No process-global flag: each frame has a separate JavaScript global object.
 * Helpers themselves are idempotent and do not replace existing methods.
 * A live engine test is still required; the offline harness stubs evaluation. */
void hook_body(void *client, void *world, word base, const char *script) {
    world_fn normal_world = (world_fn)(base + 0x168975);
    if (world == normal_world()) {
        void *frame = (void *)get(client, 4);
        void *core = frame ? (void *)get(frame, 0x10) : (void *)0;
        if (core) {
            word source = 0;
            word value[2] = {0, 0};
            ((string_fn)(base + 0x16225f))(&source, script);
            if (source) {
                ((execute_fn)(base + 0x162267))(value,
                    (char *)core + 0x320, &source, 0);
                ((destroy_fn)(base + 0x216845))(value);
                word refs = *(word *)source;
                if (refs == 2) {
                    ((destroy_fn)(base + 0x2166d7))((void *)source);
                    ((destroy_fn)(base + 0x2165a5))((void *)source);
                } else {
                    *(word *)source = refs - 2;
                }
            }
        }
    }
    /* Preserve the browser notification, including the non-normal-world path.
     * Do not access client/frame after the app callback: it can destroy them. */
    ((notify_fn)(base + 0xec4f))(client, world);
}
