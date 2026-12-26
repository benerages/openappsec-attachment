Task 5: a ring in C that never waits, for the nginx module. Repository openappsec-attachment, branch ob/05-ring, pull request against `observer`.
Files: new attachments/nginx/ngx_module/ngx_cp_observer_ring.{c,h}; new attachments/nginx/ngx_module/tests/observer/ring_test.c; .github/workflows/image.yml, only one new job `observer-ring`.
Tasks 3 and 9 run at the same time in another repository. Task 7 starts after you and uses the functions from here. CMakeLists.txt and everything else in the module stay as they are.

What it is for: the module will write a copy of each message about a request into a ring in shared memory, and `oas-agent`, a program in Rust, reads it. There is one writer and one reader. The code here knows nothing about nginx: no header of nginx, no global variable, no output, no system call.

# Interface

```c
#define OBSERVER_SEGMENTS 512
#define OBSERVER_BYTES 2101330u
#define OBSERVER_MAX_RECORD 65532u
typedef struct { unsigned char *base; uint16_t segments; uint16_t write_pos; } ObserverRing;
typedef enum { OBSERVER_WRITTEN = 0, OBSERVER_FULL = 1, OBSERVER_TOO_LARGE = 2, OBSERVER_BROKEN = -1 } ObserverResult;
/* The ring must be new. 0, or -1 if base is NULL or not aligned to 8, bytes is too small or segments is not 2 to 2048. */
int observer_ring_init(ObserverRing *ring, void *base, size_t bytes, uint16_t segments);
/* Writes the joined fragments as one message. Never waits. OBSERVER_BROKEN if read_pos is outside of the ring.
   An empty message is OBSERVER_TOO_LARGE. */
ObserverResult observer_ring_write(ObserverRing *ring, const char *const *fragments, const uint16_t *sizes, uint8_t count);
/* The 24 bytes to send, always for 512 segments. */
void observer_hello(unsigned char out[24], uint16_t worker, uint16_t workers, uint32_t pid, uint32_t uid, uint32_t gid);
/* The status, 0 to 3, or -1 if the answer is not valid. */
int observer_check_answer(const unsigned char in[16]);
typedef struct { uint64_t sessions, written, unobserved, dropped, unsent, transparent; } ObserverCounters;
/* The number of bytes written: 21 and the id, 11, and 54. */
size_t observer_answer_record(unsigned char out[85], uint32_t session, uint16_t verdict, uint32_t wait_us, uint64_t at_ns, const char *uuid, size_t uuid_len);
size_t observer_done_record(unsigned char out[11], uint32_t session, uint8_t flags, uint16_t verdict, uint16_t status);
size_t observer_counters_record(unsigned char out[54], const ObserverCounters *counters);
```

# Format of the ring

All numbers are little endian. N is the number of segments. Arithmetic on positions is done with more than 16 bits.

| Offset | Bytes | Field |
|---|---|---|
| 0 | 64 | name `observer`, filled with NUL |
| 64, 68 | 4 each | -1 |
| 72 | 4 | `size_of_memory` = 82 + (N + 1) * 4096. For 512: 2,101,330 |
| 76 | 2 | `write_pos`. Only the writer stores it |
| 78 | 2 | `read_pos`. Only the reader stores it |
| 80 | 2 | N |
| 82 + 2 * i | 2 | value of segment i, for i from 0 to N - 1. The table has 4096 bytes |
| 4178 + 4096 * i | 4096 | data of segment i |

In a new ring both positions are 0 and all values are `0xFFFE`. The reader makes it. The writer only stores `write_pos`, values and data, and only loads `read_pos`.

| Value | Meaning |
|---|---|
| 1 to 65,532 | a message begins here and has so many bytes |
| `0xFFFD` | a further segment of a message, or a segment left out at the end of the ring |
| `0xFFFE` | empty |

A message with L bytes takes n = (L + 4095) div 4096 segments and lies in one piece. It never goes on at segment 0. The segments from `read_pos` up to before `write_pos`, going on at 0 after N - 1, are in use. `read_pos = write_pos` means empty, so at least one segment always stays free.

Writing, with `w` as the own position, which is never loaded from the ring:
1. L is the sum of the lengths, in a `uint32_t`. 0 or more than 65,532 is `OBSERVER_TOO_LARGE`.
2. Load `read_pos` once, with acquire: `r`. If `r >= N`: `OBSERVER_BROKEN`.
3. Find the first segment `at` with the first row that fits, else `OBSERVER_FULL`.

| Case | `at` |
|---|---|
| `w < r` and `n < r - w` | `w` |
| `w >= r` and `n < N - w` | `w` |
| `w >= r` and `n = N - w` and `r > 0` | `w` |
| `w >= r` and `n < r` | 0, and the segments from `w` to N - 1 are left out |

4. Copy the data to the segment `at` and the following ones.
5. Store L as the value of `at`, then `0xFFFD` for the other n - 1 segments.
6. If segments are left out, store `0xFFFD` for each from `w` to N - 1.
7. The new `w` is `at + n`, and 0 instead of N. Store it as `write_pos`, with release, as the last store.

Up to step 3 nothing is stored. A writer that stops between 4 and 7 has written nothing that the reader looks at, and the next message is written from the same `w`.

Reading, which the test needs, with `r` as the own position of the reader:
1. Load `write_pos` once, with acquire: `w`. `w >= N` is an error. `w = r`: there is no message.
2. Load the value of `r`. If it is `0xFFFD` and `w < r`, segments are left out: `w = 0` is an error, all values up to N - 1 must be `0xFFFD`, and the message is at 0. Otherwise it is at `r`.
3. Its value is the length, 1 to 65,532. n must be at most `w - at` if `w > at`, else at most `N - at`.
4. Copy the bytes, store `0xFFFE` for the segments that were left out and for those of the message, then store the new `r` as `read_pos`, with release: `at + n`, and 0 instead of N.

Example with N = 4. The values are those after the step, in hexadecimal:

| Step | Result | `write_pos` | `read_pos` | Values |
|---|---|---|---|---|
| write 5000 | written | 2 | 0 | `1388 FFFD FFFE FFFE` |
| read | 5000 bytes | 2 | 2 | `FFFE FFFE FFFE FFFE` |
| write 10 | written | 3 | 2 | `FFFE FFFE 000A FFFE` |
| read | 10 bytes | 3 | 3 | `FFFE FFFE FFFE FFFE` |
| write 8000 | written at 0 | 2 | 3 | `1F40 FFFD FFFE FFFD` |
| write 1 | full | 2 | 3 | `1F40 FFFD FFFE FFFD` |
| read | 8000 bytes | 2 | 2 | `FFFE FFFE FFFE FFFE` |

Second example with N = 4 and a new ring: write 5000 (`write_pos` 2), write 5000: full, because `read_pos` is 0; read; write 5000 at 2: `write_pos` 0, values `FFFE FFFE 1388 FFFD`; write 1 at 0: `write_pos` 1, values `0001 FFFE 1388 FFFD`; write 1: full.

An empty ring takes a message of n segments at every position if and only if N >= 2 * n. So with 32 segments or more every message fits into an empty ring. N = 3 with both positions at 2: 5000 bytes are full, also at the second attempt.

# Format of the handshake and of the three records

`Hello` has 24 bytes: `OASO`, version `u16` = 1, worker `u16`, workers `u16`, N `u16` = 512, process id `u32`, user id `u32`, group id `u32`. For worker 1 of 4, process 2, user 101, group 101:

```text
4F 41 53 4F  01 00  01 00  04 00  00 02  02 00 00 00  65 00 00 00  65 00 00 00
```

The answer has 16 bytes: `OASR`, version `u16` = 1, status `u16`, N `u16`, `u16` 4096, `size_of_memory` `u32`. Status: 0 ready, 1 the version is not known, 2 too many connections, 3 N is not allowed. With status 0, the last three fields must be 512, 4096 and 2,101,330. With another status they are not looked at. Another magic, version or status is -1. Ready, and refused with 2:

```text
4F 41 53 52  01 00  00 00  00 02  00 10  52 10 20 00
4F 41 53 52  01 00  02 00  00 00  00 00  00 00 00 00
```

Every record begins with kind `u16` and session `u32`.

| Kind | From offset 6 on |
|---|---|
| `0x8001` answer | verdict `u16` (6), waiting time in microseconds `u32` (8), time in nanoseconds `u64` (12), length of the id `u8` (20), id (21). An id over 64 bytes is cut after 64 |
| `0x8002` done | flags `u8` (6), verdict `u16` (7), HTTP status `u16` (9) |
| `0x8003` counters | session 0, then six `u64`: `sessions`, `written`, `unobserved`, `dropped`, `unsent`, `transparent` |

Session 3: answer 0 after 412 microseconds at 1,000,000,000,000; answer 2 after 812 microseconds at 1,000,000,500,000 with the id `00000000-0000-4000-8000-000000000001`; done with flags 5, verdict 2, status 403; counters 10, 7, 0, 1, 1, 300:

```text
01 80  03 00 00 00  00 00  9C 01 00 00  00 10 A5 D4 E8 00 00 00  00

01 80  03 00 00 00  02 00  2C 03 00 00  20 B1 AC D4 E8 00 00 00  24
30 30 30 30 30 30 30 30 2D 30 30 30 30 2D 34 30 30 30 2D 38 30 30 30 2D
30 30 30 30 30 30 30 30 30 30 30 31

02 80  03 00 00 00  05  02 00  93 01

03 80  00 00 00 00
0A 00 00 00 00 00 00 00  07 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00
01 00 00 00 00 00 00 00  01 00 00 00 00 00 00 00  2C 01 00 00 00 00 00 00
```

# Steps

Step 1, tests in ring_test.c. It has a `main` of its own, ends at the first failure with 1 and the name of the test, and prints the name of each test that passed. The ring is memory of the test, aligned to 8 bytes and exactly 82 + (N + 1) * 4096 bytes long, so that AddressSanitizer sees every access outside. "n segments" means n * 4096 bytes, at most 65,532.
- what_is_written_is_read: lengths 1, 4095, 4096, 4097 and 65,532 for N = 2, 3, 17, 32 and 512, each if it has at most N / 2 segments.
- fragments_are_joined: `ab`, an empty one and `c` give `abc`; 44 fragments; fragments that end at other places than multiples of 4096.
- an_empty_message_and_one_of_65533_bytes_are_refused: count 0, only empty fragments, and 65,533 bytes. 65,532 bytes are written. Two fragments of 65,535 bytes are too large. No byte of the ring is changed by a refused message.
- a_message_never_wraps and a_message_can_end_at_the_last_segment: the two examples for N = 4, with positions and values after each step.
- a_full_ring_refuses_and_keeps_everything: no byte is changed, then all messages can be read.
- one_segment_always_stays_free: for N = 2 to 9, N - 1 messages of 1 byte fit into a new ring, the next one is full.
- a_body_of_1_mib_in_pieces_of_16_kib_fits: N = 512, 64 messages of 16,392 bytes without reading; `write_pos` is 320.
- random_traffic_arrives_in_order: 100,000 messages in all, with a fixed seed, for N = 2 to 40, at most N / 2 segments per message, compared with a list in the test.
- an_empty_ring_takes_every_message_from_32_segments_on: N = 32, 33 and 512, both positions at every place, 1 to 16 segments.
- a_small_empty_ring_can_refuse: N = 3 as above.
- read_pos_outside_is_broken: `read_pos` = N, N + 1 and 65,535. No byte is changed. With a valid `read_pos` the next message is written.
- write_pos_is_never_read_back: before each message the test overwrites `write_pos`, N, `size_of_memory` and all values with random numbers. The writer stays inside of the ring, and the message is where its own position says.
- a_ring_that_does_not_fit_is_refused: `observer_ring_init` with NULL, a base that is not aligned, one byte too few, 0, 1 and 2049 segments gives -1; 2 and 2048 give 0.
- the_bytes_of_hello_and_of_the_records_are_fixed: all examples above.
- an_id_has_at_most_64_bytes: ids of 0, 36, 63, 64 and 65 bytes give 21, 57, 84, 85 and 85 bytes. Nothing is written behind them.
- an_answer_with_another_value_is_refused: the ready answer gives 0, status 1, 2 and 3 give 1, 2 and 3. Then the ready answer with each of its 16 bytes changed: status 1 to 3 or -1, never 0.
- two_threads: N = 32, a reader in one thread and the writer in the other one, 100,000 messages of 1 to 65,532 bytes with number, length and a pattern. The writer tries again after "full" and calls `sched_yield` in the test. All arrive whole and in order.
Step 2: see them fail, then implement.
- `memcpy` for the data, `__atomic_load_n(…, __ATOMIC_ACQUIRE)` for `read_pos`, `__atomic_store_n(…, __ATOMIC_RELEASE)` for `write_pos`. Nothing else is needed, because the release comes after all other stores.
- All three positions of 16 bits stand at even addresses. Write the numbers of the handshake and of the records byte by byte.
- Between the first and the last store of a message there is no system call and no output.
- `observer_ring_init` accepts small N, because the tests need them. The module asks for exactly 512 with `observer_check_answer`.
- Aim at no more than 200 lines in the .c file.
Step 3, in tests/observer:
`cc -std=c11 -Wall -Wextra -Werror -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all ring_test.c ../../ngx_cp_observer_ring.c -o ring_test -pthread && ./ring_test`
Then the same with `-fsanitize=thread` in place of the two others. Expected: exit code 0 and no report. If ThreadSanitizer does not start on your system, run it with `setarch -R`.
Step 4: the job `observer-ring` in image.yml, on ubuntu-24.04 and ubuntu-24.04-arm, with the `if` of the rules, `contents: read` and 15 minutes at most. It runs both commands of step 3. It needs no other job and no other job needs it.

Needed by: task 7 (the module), task 6 (compares this ring with the one in Rust).
Not part of the task: sockets, mapping of memory, anything of nginx, CMakeLists.txt, README.md.
One commit: "Add a ring that never waits".
The pull request says: the lines of the .c file; the tests on both architectures with the time of `two_threads`; which steps of the format have which line; the time to write a message of 100 bytes and one of 16,392 bytes without a sanitizer, measured once and not checked by a test.
