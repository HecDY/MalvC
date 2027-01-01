__declspec(dllimport) void *GetStdHandle(int n_std_handle);
__declspec(dllimport) int WriteFile(void *file, const void *buffer,
                                    unsigned int bytes_to_write,
                                    unsigned int *bytes_written,
                                    void *overlapped);
__declspec(dllimport) void ExitProcess(unsigned int exit_code);

static const char msg[] = "ola do sample PE\n";

int mainCRTStartup(void)
{
    unsigned int written = 0;
    void *out = GetStdHandle(-11);

    WriteFile(out, msg, (unsigned int)(sizeof(msg) - 1), &written, 0);
    ExitProcess(42);
    return 42;
}
