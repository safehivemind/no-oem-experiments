/*
 * Minimal QuickJS WASI engine for the edge-tee measured WASM runner.
 *
 * This is the FIXED engine (measured TCB). The dynamic workload is a raw .js
 * file passed as argv[1] (preopened by the host); its sha256 is the workload
 * id hash(W). The engine exposes exactly two host calls to the workload — the
 * entire capability surface:
 *     readInput()  -> string   (the host-provided input, delivered on stdin)
 *     print(...)   -> void      (workload output, written to stdout)
 * No ambient filesystem, sockets, clock, or env are reachable from JS.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "quickjs.h"

static char  *g_input;      /* stdin, slurped once */
static size_t g_input_len;

static JSValue js_read_input(JSContext *ctx, JSValueConst this_val,
                             int argc, JSValueConst *argv) {
    return JS_NewStringLen(ctx, g_input ? g_input : "", g_input_len);
}

static JSValue js_print(JSContext *ctx, JSValueConst this_val,
                        int argc, JSValueConst *argv) {
    for (int i = 0; i < argc; i++) {
        size_t len;
        const char *s = JS_ToCStringLen(ctx, &len, argv[i]);
        if (!s) return JS_EXCEPTION;
        if (i) fputc(' ', stdout);
        fwrite(s, 1, len, stdout);
        JS_FreeCString(ctx, s);
    }
    fputc('\n', stdout);
    return JS_UNDEFINED;
}

static char *slurp(FILE *f, size_t *out_len) {
    size_t cap = 4096, len = 0;
    char *buf = malloc(cap);
    for (;;) {
        if (len + 1 >= cap) buf = realloc(buf, cap *= 2);
        size_t n = fread(buf + len, 1, cap - len - 1, f);
        len += n;
        if (n == 0) break;
    }
    buf[len] = '\0';
    *out_len = len;
    return buf;
}

static void dump_error(JSContext *ctx) {
    JSValue e = JS_GetException(ctx);
    const char *s = JS_ToCString(ctx, e);
    fprintf(stderr, "workload error: %s\n", s ? s : "(unknown)");
    if (s) JS_FreeCString(ctx, s);
    JSValue st = JS_GetPropertyStr(ctx, e, "stack");
    if (!JS_IsUndefined(st)) {
        const char *ss = JS_ToCString(ctx, st);
        if (ss) { fprintf(stderr, "%s\n", ss); JS_FreeCString(ctx, ss); }
    }
    JS_FreeValue(ctx, st);
    JS_FreeValue(ctx, e);
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: engine <workload.js>\n"); return 2; }

    FILE *wf = fopen(argv[1], "rb");
    if (!wf) { fprintf(stderr, "cannot open workload %s\n", argv[1]); return 2; }
    size_t src_len;
    char *src = slurp(wf, &src_len);
    fclose(wf);

    g_input = slurp(stdin, &g_input_len);

    JSRuntime *rt = JS_NewRuntime();
    JSContext *ctx = JS_NewContext(rt);

    JSValue g = JS_GetGlobalObject(ctx);
    JS_SetPropertyStr(ctx, g, "readInput", JS_NewCFunction(ctx, js_read_input, "readInput", 0));
    JS_SetPropertyStr(ctx, g, "print",     JS_NewCFunction(ctx, js_print, "print", 1));
    JSValue console = JS_NewObject(ctx);
    JS_SetPropertyStr(ctx, console, "log", JS_NewCFunction(ctx, js_print, "log", 1));
    JS_SetPropertyStr(ctx, g, "console", console);
    JS_FreeValue(ctx, g);

    int rc = 0;
    JSValue r = JS_Eval(ctx, src, src_len, argv[1], JS_EVAL_TYPE_GLOBAL);
    if (JS_IsException(r)) { dump_error(ctx); rc = 1; }
    JS_FreeValue(ctx, r);

    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    free(src);
    free(g_input);
    fflush(stdout);
    return rc;
}
