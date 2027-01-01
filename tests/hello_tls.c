/* Sample PE com callback TLS, sem CRT.
   _tls_index e _tls_used sao definidos na mao porque,
   sem runtime, ninguem preenche o diretorio TLS. */

__declspec(dllimport) void *GetStdHandle(int n_std_handle);
__declspec(dllimport) int WriteFile(void *file, const void *buffer,
                                    unsigned int bytes_to_write,
                                    unsigned int *bytes_written,
                                    void *overlapped);
__declspec(dllimport) void ExitProcess(unsigned int exit_code);

static const char msg[] = "ola do sample TLS\n";
unsigned long _tls_index;
static __declspec(thread) int tls_var = 42;

static void __stdcall tls_callback(void *handle, unsigned int reason,
                                   void *reserved)
{
    (void)handle;
    (void)reason;
    (void)reserved;
    tls_var++;
}

#pragma section(".CRT$XLB", read)
__declspec(allocate(".CRT$XLB"))
void (__stdcall *const tls_callback_ptr)(void *, unsigned int, void *) =
    tls_callback;


#pragma section(".tls$AAA", read, write)
__declspec(allocate(".tls$AAA")) char __tls_start = 0;

#pragma section(".tls$ZZZ", read, write)
__declspec(allocate(".tls$ZZZ")) char __tls_end = 0;

#pragma section(".CRT$XLA", read)
__declspec(allocate(".CRT$XLA"))
void (__stdcall *const __xl_a)(void *, unsigned int, void *) = 0;

#pragma section(".CRT$XLZ", read)
__declspec(allocate(".CRT$XLZ"))
void (__stdcall *const __xl_z)(void *, unsigned int, void *) = 0;

typedef struct {
    void *start_address_of_raw_data;
    void *end_address_of_raw_data;
    void *address_of_index;
    void *address_of_callbacks;
    unsigned int size_of_zero_fill;
    unsigned int characteristics;
} tls_directory_t;

const tls_directory_t _tls_used = {
    &__tls_start,
    &__tls_end,
    &_tls_index,
    (void *)(&__xl_a + 1),
    0,
    0
};

int mainCRTStartup(void)
{
    unsigned int written = 0;
    void *out = GetStdHandle(-11);

    WriteFile(out, msg, (unsigned int)(sizeof(msg) - 1), &written, 0);
    ExitProcess((unsigned int)tls_var);
    return tls_var;
}
