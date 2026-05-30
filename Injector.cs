using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

namespace DllInjector
{
    public class Injector
    {
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Auto)]
        private static extern IntPtr GetModuleHandle(string lpModuleName);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Ansi)]
        private static extern IntPtr GetProcAddress(IntPtr hModule, string lpProcName);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr VirtualAllocEx(IntPtr hProcess, IntPtr lpAddress, uint dwSize, uint flAllocationType, uint flProtect);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool WriteProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress, byte[] lpBuffer, uint nSize, out IntPtr lpNumberOfBytesWritten);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr CreateRemoteThread(IntPtr hProcess, IntPtr lpThreadAttributes, uint dwStackSize, IntPtr lpStartAddress, IntPtr lpParameter, uint dwCreationFlags, out IntPtr lpThreadId);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        private const uint PROCESS_ALL_ACCESS = 0x000F0000 | 0x00100000 | 0xFFFF;
        private const uint MEM_COMMIT = 0x1000;
        private const uint MEM_RESERVE = 0x2000;
        private const uint PAGE_READWRITE = 0x04;

        public static InjectionResult Inject(int processId, string dllPath)
        {
            IntPtr hProcess = OpenProcess(PROCESS_ALL_ACCESS, false, processId);
            if (hProcess == IntPtr.Zero)
                return new InjectionResult(false, "Failed to open process. Error code: " + Marshal.GetLastWin32Error());

            try
            {
                IntPtr loadLibraryAddr = GetProcAddress(GetModuleHandle("kernel32.dll"), "LoadLibraryW");
                if (loadLibraryAddr == IntPtr.Zero)
                    return new InjectionResult(false, "Failed to get LoadLibraryW address.");

                uint size = (uint)((dllPath.Length + 1) * 2); // Unicode
                IntPtr allocMemAddress = VirtualAllocEx(hProcess, IntPtr.Zero, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                if (allocMemAddress == IntPtr.Zero)
                    return new InjectionResult(false, "Failed to allocate memory in target process.");

                byte[] dllBytes = Encoding.Unicode.GetBytes(dllPath + "\0");
                if (!WriteProcessMemory(hProcess, allocMemAddress, dllBytes, (uint)dllBytes.Length, out _))
                    return new InjectionResult(false, "Failed to write DLL path to process memory.");

                IntPtr hThread = CreateRemoteThread(hProcess, IntPtr.Zero, 0, loadLibraryAddr, allocMemAddress, 0, out _);
                if (hThread == IntPtr.Zero)
                    return new InjectionResult(false, "Failed to create remote thread.");

                CloseHandle(hThread);
                return new InjectionResult(true, "Successfully injected!");
            }
            finally
            {
                CloseHandle(hProcess);
            }
        }
    }

    public class InjectionResult
    {
        public bool Success { get; }
        public string Message { get; }

        public InjectionResult(bool success, string message)
        {
            Success = success;
            Message = message;
        }
    }
}
