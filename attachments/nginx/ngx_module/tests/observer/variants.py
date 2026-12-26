# Trial, not to be kept: which test tells a changed ring apart from the right one.
import subprocess, sys, time
src = open("../../ngx_cp_observer_ring.c").read()
V = [
 ("none", None, None),
 ("acquire", "__ATOMIC_ACQUIRE", "__ATOMIC_RELAXED"),
 ("release", "__ATOMIC_RELEASE", "__ATOMIC_RELAXED"),
 ("r_limit", "r >= segments", "r > segments"),
 ("row1", "n >= r - w", "n > r - w"),
 ("row1_less", "n >= r - w", "n + 1 >= r - w"),
 ("row2", "(n == segments - w && r > 0)", "n == segments - w"),
 ("row3", " || (n == segments - w && r > 0)", ""),
 ("row4", "} else if (n < r) {", "} else if (n <= r) {"),
 ("row4_less", "} else if (n < r) {", "} else if (n + 1 < r) {"),
 ("no_left_out", "if (at != w) {", "if (0) {"),
 ("left_out_late", "for (i = w; i < segments", "for (i = w + 1; i < segments"),
 ("left_out_long", "for (i = w; i < segments", "for (i = w; i <= segments"),
 ("further_short", "for (i = 1; i < n; i++)", "for (i = 1; i + 1 < n; i++)"),
 ("further_long", "for (i = 1; i < n; i++)", "for (i = 1; i <= n; i++)"),
 ("no_return_to_0", "at + n == segments ? 0 : at + n", "at + n"),
 ("empty", "length == 0 || ", ""),
 ("too_large", "length > OBSERVER_MAX_RECORD", "length > OBSERVER_MAX_RECORD + 1"),
 ("sum_16", "length += sizes[i]", "length = (uint16_t)(length + sizes[i])"),
 ("round", "(length + SEGMENT_BYTES - 1) / SEGMENT_BYTES", "length / SEGMENT_BYTES + 1"),
 ("null", "        if (sizes[i] == 0) continue;\n", ""),
 ("reads_own", "w = ring->write_pos", "w = *ring_field(ring, WRITE_POS_OFFSET)"),
 ("reads_n", "segments = ring->segments", "segments = *ring_field(ring, 80)"),
 ("early_position", "    // Step 4: the data\n", "    __atomic_store_n(ring_field(ring, WRITE_POS_OFFSET), (uint16_t)((at + n) % segments), __ATOMIC_RELEASE);\n"),
 ("early_own", "    // Step 2: the position of the reader, loaded once\n", "    ring->write_pos = (uint16_t)((w + n) % segments);\n"),
 ("stores_read_pos", "    // Step 5: the values of the message\n", "    *ring_field(ring, READ_POS_OFFSET) = (uint16_t)r;\n"),
 ("stores_more", "    // Step 5: the values of the message\n", "    if (at + n < segments) *ring_field(ring, VALUES_OFFSET + 2 * (at + n)) = VALUE_FURTHER;\n"),
 ("stores_size", "    // Step 5: the values of the message\n", "    ring->base[72] = 0;\n"),
 ("stores_table_rest", "    // Step 5: the values of the message\n", "    ring->base[VALUES_OFFSET + 2 * segments] = 1;\n"),
 ("stores_data_rest", "    // Step 5: the values of the message\n", "    if (length % SEGMENT_BYTES != 0) *data = 0;\n"),
 ("align", "(uintptr_t)base % 8 != 0", "(uintptr_t)base % 4 != 0"),
 ("bytes", "bytes < VALUES_OFFSET", "bytes + 1 < VALUES_OFFSET"),
 ("status", "status > MAX_STATUS", "status > MAX_STATUS + 1"),
 ("answer_n", "    if (get(in + 8, 2) != OBSERVER_SEGMENTS) return -1;\n", ""),
 ("answer_size", " || get(in + 12, 4) != OBSERVER_BYTES", ""),
 ("id_cut", "uuid_len > MAX_ID_BYTES", "uuid_len > MAX_ID_BYTES + 1"),
]
KEEP = ("none", "left_out_long", "stores_size", "stores_data_rest", "acquire", "release")
for name, old, new in V:
    if name not in KEEP: continue
    text = src
    if old:
        assert src.count(old) == 1, name
        text = src.replace(old, new)
    open("../../variant.c", "w").write(text)
    line = [f"{name:18}"]
    seen = False
    for san in ("address,undefined", "thread"):
        subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-O1", "-g", "-fsanitize=" + san, "-fno-sanitize-recover=all",
                        "ring_test.c", "../../variant.c", "-o", "variant", "-pthread"], check=True, stderr=subprocess.DEVNULL)
        t0 = time.time()
        try:
            p = subprocess.run(["setarch", "-R", "./variant"], capture_output=True, text=True, timeout=400)
            print(name, san, "%.0f s" % (time.time() - t0), (p.stdout + p.stderr).count("WARNING: ThreadSanitizer"))
            out = p.stdout + p.stderr
            code = p.returncode
        except subprocess.TimeoutExpired:
            out, code = "", "time"
        what = [l for l in out.splitlines() if "FAILED" in l or "SUMMARY" in l or "runtime error" in l][:1]
        seen = seen or code != 0
        line.append(f"{san[:7]}={code} {what[0][:150] if what else ''}")
    print(" | ".join(line), "" if seen or not old else "NOT SEEN", flush=True)

subprocess.run("setarch -R env TSAN_OPTIONS=halt_on_error=1 ./variant two_threads; echo code $?", shell=True)
