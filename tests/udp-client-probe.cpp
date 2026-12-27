// A stand-in for the Windows client's side of the nfapi interface, for tests.
// It contains no ExitLag code and makes no claim about ExitLag's own choices.
// The first payload byte selects an answer so each bridge path can be checked:
//   P  forward the datagram to the local proxy in EXITLAG_PROBE_PROXY
//   H  keep the datagram and answer later from another thread
//   N  answer with the Windows path of the process that owns the socket
//   *  pass the datagram through unchanged
// SPDX-License-Identifier: GPL-3.0-only
typedef unsigned long DWORD;
typedef unsigned __int64 ENDPOINT_ID;
typedef void *HANDLE;
#define WINAPI __stdcall
extern "C" {
__declspec(dllimport) void WINAPI Sleep(DWORD);
__declspec(dllimport) DWORD WINAPI GetEnvironmentVariableW(const wchar_t *, wchar_t *, DWORD);
__declspec(dllimport) HANDLE WINAPI CreateThread(void *, unsigned __int64, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *);
}
typedef enum _NF_STATUS { NF_STATUS_SUCCESS = 0, NF_STATUS_FAIL = -1 } NF_STATUS;
#pragma pack(push, 1)
struct NF_UDP_CONN_INFO { DWORD processId; unsigned short ip_family; unsigned char localAddress[28]; };
#pragma pack(pop)
namespace nfapi {
typedef struct _NF_UDP_OPTIONS NF_UDP_OPTIONS;
class NF_EventHandler;
__declspec(dllimport) NF_STATUS nf_init(const char *, NF_EventHandler *);
__declspec(dllimport) int nf_getProcessNameFromKernel(DWORD, wchar_t *, DWORD);
__declspec(dllimport) NF_STATUS nf_udpPostSend(ENDPOINT_ID, const unsigned char *, const char *, int, NF_UDP_OPTIONS __unaligned *);
__declspec(dllimport) NF_STATUS nf_udpPostReceive(ENDPOINT_ID, const unsigned char *, const char *, int, NF_UDP_OPTIONS __unaligned *);
}

using nfapi::NF_UDP_OPTIONS;

static unsigned char g_proxy[28], g_remote[28];
static DWORD g_pid;
static char g_held[1500];
static ENDPOINT_ID g_id;
static volatile long g_length;

static void nothing(void *) {}
static void udp_created(void *, ENDPOINT_ID, NF_UDP_CONN_INFO *info) { g_pid = info->processId; }
static void udp_receive(void *, ENDPOINT_ID id, const unsigned char *remote, const char *data, int length, NF_UDP_OPTIONS *options)
{
    nfapi::nf_udpPostReceive(id, remote, data, length, options);
}
static void udp_send(void *, ENDPOINT_ID id, const unsigned char *remote, const char *data, int length, NF_UDP_OPTIONS *options)
{
    char kind = length ? data[0] : 0;
    if (kind == 'P') {
        nfapi::nf_udpPostSend(id, g_proxy, data, length, options);
    } else if (kind == 'H' && length <= (int)sizeof(g_held)) {
        for (int i = 0; i < length; ++i) ((volatile char *)g_held)[i] = data[i];
        for (int i = 0; i < 28; ++i) ((volatile unsigned char *)g_remote)[i] = remote[i];
        g_id = id; g_length = length;
    } else if (kind == 'N') {
        static wchar_t path[260];
        static char text[260];
        int size = 0;
        if (nfapi::nf_getProcessNameFromKernel(g_pid, path, 260))
            for (; size < 259 && path[size]; ++size) ((volatile char *)text)[size] = (char)path[size];
        nfapi::nf_udpPostReceive(id, remote, text, size, options);
    } else {
        nfapi::nf_udpPostSend(id, remote, data, length, options);
    }
}
static DWORD WINAPI later(void *)
{
    for (;;) {
        Sleep(20);
        long length = g_length;
        if (!length) continue;
        g_length = 0;
        nfapi::nf_udpPostReceive(g_id, g_remote, g_held, (int)length, 0);
    }
}

// Entries 9 to 13 are the UDP callbacks. The shim calls the others only for TCP.
static void *const g_table[16] = {
    (void *)nothing, (void *)nothing, (void *)nothing, (void *)nothing,
    (void *)nothing, (void *)nothing, (void *)nothing, (void *)nothing,
    (void *)nothing, (void *)udp_created, (void *)nothing, (void *)nothing,
    (void *)udp_receive, (void *)udp_send, (void *)nothing, (void *)nothing };
static void *const *g_object = g_table;

extern "C" int mainCRTStartup()
{
    wchar_t text[8];
    DWORD size = GetEnvironmentVariableW(L"EXITLAG_PROBE_PROXY", text, 8);
    unsigned int port = 0;
    for (DWORD i = 0; i < size && i < 5; ++i) port = port * 10 + (text[i] - L'0');
    g_proxy[0] = 2; g_proxy[2] = (unsigned char)(port >> 8); g_proxy[3] = (unsigned char)port;
    g_proxy[4] = 127; g_proxy[7] = 1;
    CreateThread(0, 0, later, 0, 0, 0);
    if (nfapi::nf_init("udp-client-probe", (nfapi::NF_EventHandler *)&g_object) != NF_STATUS_SUCCESS) return 1;
    Sleep(60000);
    return 0;
}
