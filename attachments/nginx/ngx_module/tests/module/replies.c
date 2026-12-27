// Part of the fork benerages/openappsec-attachment. Licensed under the Apache License, Version 2.0.

/// @file replies.c
/// @brief Notes the messages between the module and the C++ agent, and gives the module answers that the agent has no
/// setting for. Only for tests.
///
/// nginx loads it with LD_PRELOAD, in front of the library of the queue. The file /tests/messages gets each message and
/// each answer as a Record. If it is not there, nothing is noted.
/// It changes the answers of the C++ agent to requests with /replies/<name>/ in their URI:
///   custom-headers, custom-body, custom-end    a response of its own after the headers, a piece of the body, the end
///   moved, moved-<text>                        a redirect after a piece of the body
///   later, later-end                           the verdict about a piece of the response, or about its end, comes when
///                                              the module asks for the second time
///   later-request                              the same for a piece of the body of the request
///   later-blocked, later-end-blocked, later-request-blocked
///                                              this verdict blocks
///   later-refused-<...>                        the same, but the first question cannot be sent
///   blocked, blocked-response                  the verdict about a piece of a body blocks
///   blocked-<...>refused, blocked-<...>slow    the same, but the end after it cannot be sent, or only after some time
///   end-lost                                   the answer to the end of the request cannot be read
///   change-<n>                                 the word [here] before the content of buffer n of the request
/// It uses no library, because the one of nginx can be another one than the one of the compiler.
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>

#include "nano_attachment_common.h"
#include "shmem_ipc_2.h"

#define NEXT_LIBRARY ((void *)-1)
#define MAX_OPEN 4096
#define MESSAGE_TOO_LARGE (-2) ///< What the queue says about a message that never fits.
#define LONG_TIME 11 ///< Seconds. The module does not wait so long with the configuration "patient" of run.sh.
#define MESSAGES "/tests/messages"
#define MAX_DATA 65536 ///< No message is larger.
#define KIND_OF_ANSWER 0x8001 ///< The kind of a record about an answer.
#define VISIBLE __attribute__((visibility("default")))

extern void *dlsym(void *handle, const char *name);

static uint32_t session; ///< The session of the last start, 0 if its answers stay as they are.
static char name[32];
static uint16_t kinds[MAX_OPEN]; ///< The messages of the session without an answer.
static uint8_t numbers[MAX_OPEN];
static unsigned first, end;
static unsigned bodies; ///< Pieces of the body that have an answer.
static unsigned asked; ///< How often the module has asked again.
static int is_ours; ///< The answer that was read last is about the session.
static char answer[256];
static uint32_t answered_session; ///< The session and the verdict of the answer that was read last.
static uint16_t answered_verdict;

/// What stands in the file before the bytes of a message.
typedef struct {
    uint32_t size; ///< Bytes of the message, 0 if it was not sent.
    uint32_t session;
    uint16_t kind;
    int16_t result; ///< What the queue says about a message, or the verdict of an answer.
} Record;

static int
is_name(const char *other)
{
    unsigned i = 0;

    while (name[i] != 0 && name[i] == other[i]) i++;
    return name[i] == other[i];
}

static int
begins_with(const char *other)
{
    unsigned i;

    for (i = 0; other[i] != 0; i++) {
        if (name[i] != other[i]) return 0;
    }
    return 1;
}

static int
ends_with(const char *other)
{
    unsigned size = 0, other_size = 0;

    while (name[size] != 0) size++;
    while (other[other_size] != 0) other_size++;
    while (size > 0 && other_size > 0 && name[size - 1] == other[other_size - 1]) size--, other_size--;
    return other_size == 0;
}

static unsigned
copy(char *to, const char *from, unsigned size)
{
    unsigned i;

    for (i = 0; i < size; i++) to[i] = from[i];
    return size;
}

static void
begin(uint32_t number, const char *uri, unsigned size)
{
    static const char mark[] = "/replies/";
    unsigned i, at = sizeof(mark) - 1;

    session = first = end = bodies = asked = 0;
    if (size <= at) return;
    for (i = 0; i < at; i++) {
        if (uri[i] != mark[i]) return;
    }
    for (i = 0; at < size && uri[at] != '/' && i < sizeof(name) - 1; ) name[i++] = uri[at++];
    name[i] = 0;
    session = number;
}

/// @brief Adds a record to the file. The parts are those of a message, or none.
static void
note(uint32_t number, uint16_t kind, int result, const uint16_t *sizes, const char **parts, unsigned count)
{
    static int (*open_file)(const char *, int, ...);
    static long (*write_file)(int, const void *, unsigned long);
    static int file;
    static char line[sizeof(Record) + MAX_DATA];
    Record record = { 0, number, kind, (int16_t)result };
    unsigned i;

    if (write_file == 0) {
        *(void **)&open_file = dlsym(NEXT_LIBRARY, "open");
        *(void **)&write_file = dlsym(NEXT_LIBRARY, "write");
        file = open_file(MESSAGES, O_WRONLY | O_APPEND | O_CLOEXEC);
    }
    if (file < 0) return;
    for (i = 0; i < count && record.size + sizes[i] <= MAX_DATA; i++) {
        record.size += copy(line + sizeof(record) + record.size, parts[i], sizes[i]);
    }
    copy(line, (const char *)&record, sizeof(record));
    (void)write_file(file, line, sizeof(record) + record.size);
}

static uint16_t
custom_answer(HttpReplyFromService *reply)
{
    static const char key[] = "X-Own", value[] = "yes", body[] = "own answer\n";
    HttpCustomResponseData *data = reply->modify_data->custom_response_data;
    HttpHeaderPackedData *header = (HttpHeaderPackedData *)data->data;
    unsigned size = 0;

    reply->verdict = TRAFFIC_VERDICT_CUSTOM_RESPONSE;
    reply->modification_count = 1;
    data->response_code = 418;
    data->headers_count = 1;
    data->body_size = sizeof(body) - 1;
    header->key_size = sizeof(key) - 1;
    header->value_size = sizeof(value) - 1;
    size += copy(header->data, key, sizeof(key) - 1);
    size += copy(header->data + size, value, sizeof(value) - 1);
    size += copy(header->data + size, body, sizeof(body) - 1);
    return (uint16_t)(header->data + size - answer);
}

static uint16_t
blocking_answer(HttpReplyFromService *reply)
{
    static const char text[] = "TitleBody00000000-0000-4000-8000-000000000001";
    HttpWebResponseData *data = reply->modify_data->web_response_data;
    char *to = data->response_data.custom_response_data.data;

    reply->verdict = TRAFFIC_VERDICT_DROP;
    reply->modification_count = 1;
    data->web_response_type = CUSTOM_WEB_RESPONSE;
    data->uuid_size = 36;
    data->response_data.custom_response_data.response_code = 406;
    data->response_data.custom_response_data.title_size = 5;
    data->response_data.custom_response_data.body_size = 4;
    return (uint16_t)(to + copy(to, text, sizeof(text) - 1) - answer);
}

static uint16_t
redirecting_answer(HttpReplyFromService *reply)
{
    static const char location[] = "https://www.example.com/moved", id[] = "00000000-0000-4000-8000-000000000001";
    HttpWebResponseData *data = reply->modify_data->web_response_data;
    char *to = data->response_data.redirect_data.redirect_location;

    reply->verdict = TRAFFIC_VERDICT_DROP;
    reply->modification_count = 1;
    data->web_response_type = REDIRECT_WEB_RESPONSE;
    data->uuid_size = sizeof(id) - 1;
    data->response_data.redirect_data.add_event_id = 1;
    data->response_data.redirect_data.redirect_location_size = sizeof(location) - 1;
    to += copy(to, location, sizeof(location) - 1);
    return (uint16_t)(to + copy(to, id, sizeof(id) - 1) - answer);
}

static uint16_t
changing_answer(HttpReplyFromService *reply, uint8_t number)
{
    static const char text[] = "[here]";
    HttpInjectData *data = reply->modify_data->inject_data;

    reply->verdict = TRAFFIC_VERDICT_INJECT;
    reply->modification_count = 1;
    data->injection_pos = 0;
    data->mod_type = INJECT;
    data->injection_size = sizeof(text) - 1;
    data->is_header = 0;
    data->orig_buff_index = number;
    copy(data->data, text, sizeof(text)); // the module looks for the end of the text
    return (uint16_t)(data->data + sizeof(text) - answer);
}

/// @brief Does what the name of the session says about a message that is not sent yet.
/// @returns What the module gets instead of the message, 0 if it is sent.
static int
hold_message(uint16_t kind)
{
    static unsigned (*wait)(unsigned);

    if (kind == REQUEST_DELAYED_VERDICT && asked == 0 && begins_with("later-refused")) {
        asked = 1;
        return MESSAGE_TOO_LARGE;
    }
    if (!begins_with("blocked") || kind != (begins_with("blocked-response") ? RESPONSE_END : REQUEST_END)) return 0;
    if (ends_with("refused")) return MESSAGE_TOO_LARGE;
    if (ends_with("slow")) {
        if (wait == 0) *(void **)&wait = dlsym(NEXT_LIBRARY, "sleep");
        wait(LONG_TIME);
    }
    return 0;
}

/// @brief Gives the size of another answer to a message, 0 if the answer stays as it is.
static uint16_t
other_answer(HttpReplyFromService *reply, uint16_t kind, uint8_t number)
{
    static const char change[] = "change-";
    unsigned i, wanted = 0;
    uint16_t held;

    if (kind == REQUEST_HEADER && is_name("custom-headers")) return custom_answer(reply);
    if (kind == REQUEST_BODY && is_name("custom-body")) return custom_answer(reply);
    if (kind == REQUEST_BODY && begins_with("moved")) return redirecting_answer(reply);
    if (kind == REQUEST_END && is_name("custom-end")) return custom_answer(reply);

    if (begins_with("blocked")) {
        return kind == (begins_with("blocked-response") ? RESPONSE_BODY : REQUEST_BODY) ? blocking_answer(reply) : 0;
    }

    if (begins_with("later")) {
        held = begins_with("later-request") || begins_with("later-refused-request") ? REQUEST_BODY :
            begins_with("later-end") ? RESPONSE_END : RESPONSE_BODY;
        if (kind != held && kind != REQUEST_DELAYED_VERDICT) return 0;
        if (kind == REQUEST_DELAYED_VERDICT && asked > 0 && ends_with("blocked")) return blocking_answer(reply);
        reply->verdict = asked == 0 ? TRAFFIC_VERDICT_DELAYED : TRAFFIC_VERDICT_INSPECT;
        reply->modification_count = 0;
        return sizeof(*reply);
    }

    if (!begins_with(change)) return 0;
    for (i = sizeof(change) - 1; name[i] >= '0' && name[i] <= '9'; i++) wanted = wanted * 10 + (unsigned)(name[i] - '0');
    return kind == REQUEST_BODY && bodies == wanted ? changing_answer(reply, number) : 0;
}

VISIBLE int
sendChunkedData(SharedMemoryIPC *ipc, const uint16_t *sizes, const char **parts, const uint8_t count)
{
    static int (*next)(SharedMemoryIPC *, const uint16_t *, const char **, const uint8_t);
    static const uint16_t delayed = REQUEST_DELAYED_VERDICT;
    const char *question[2];
    uint16_t kind;
    uint32_t number;
    int result;

    if (next == 0) *(void **)&next = dlsym(NEXT_LIBRARY, "sendChunkedData");
    if (count < 2) return next(ipc, sizes, parts, count);
    copy((char *)&kind, parts[0], sizeof(kind));
    copy((char *)&number, parts[1], sizeof(number));
    if (session != 0 && number == session) {
        result = hold_message(kind);
        if (result != 0) {
            note(number, kind, result, sizes, parts, 0);
            return result;
        }
    }
    if (session != 0 && number == session && begins_with("later") && (kind == RESPONSE_BODY || kind == RESPONSE_END)) {
        // After its verdict about a response, the C++ agent gives no further one. So it only gets a question.
        question[0] = (const char *)&delayed;
        question[1] = parts[1];
        result = next(ipc, sizes, question, 2);
    } else {
        result = next(ipc, sizes, parts, count);
    }
    note(number, kind, result, sizes, parts, result == 0 ? count : 0);
    if (result != 0) return result;
    if (kind == REQUEST_START) begin(number, parts[2 + URI_DATA], sizes[2 + URI_DATA]);
    if (session == 0 || number != session || end == MAX_OPEN) return result;
    numbers[end] = kind == REQUEST_BODY ? (uint8_t)parts[3][0] : 0;
    kinds[end++] = kind;
    return result;
}

VISIBLE int
receiveData(SharedMemoryIPC *ipc, uint16_t *size, const char **data)
{
    static int (*next)(SharedMemoryIPC *, uint16_t *, const char **);
    HttpReplyFromService *reply = (HttpReplyFromService *)answer;
    uint16_t other;
    int result;

    if (next == 0) *(void **)&next = dlsym(NEXT_LIBRARY, "receiveData");
    result = next(ipc, size, data);
    is_ours = 0;
    answered_session = 0;
    if (result != 0 || *data == 0) return result;
    copy(answer, *data, sizeof(*reply));
    answered_session = reply->session_id;
    answered_verdict = reply->verdict;
    if (session == 0) return result;
    if (reply->session_id != session || first == end || reply->verdict == TRAFFIC_VERDICT_RECONF ||
        reply->verdict == LIMIT_RESPONSE_HEADERS) {
        return result;
    }
    is_ours = 1;
    if (kinds[first] == REQUEST_END && is_name("end-lost")) return -1;
    other = other_answer(reply, kinds[first], numbers[first]);
    if (other == 0) return result;
    answered_verdict = reply->verdict;
    *size = other;
    *data = answer;
    return result;
}

VISIBLE int
popData(SharedMemoryIPC *ipc)
{
    static int (*next)(SharedMemoryIPC *);

    if (next == 0) *(void **)&next = dlsym(NEXT_LIBRARY, "popData");
    if (answered_session != 0) note(answered_session, KIND_OF_ANSWER, answered_verdict, 0, 0, 0);
    answered_session = 0;
    if (is_ours) {
        if (kinds[first] == REQUEST_BODY) bodies++;
        if (kinds[first] == REQUEST_DELAYED_VERDICT) asked++;
        first++;
        is_ours = 0;
    }
    return next(ipc);
}
