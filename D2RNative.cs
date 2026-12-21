// D2R 런처가 쓰는 Windows API 호출 모음.
// PowerShell 5.1의 Add-Type(.NET Framework csc, C# 5)로 컴파일되므로 최신 C# 문법은 쓰지 않는다.
//
// 하는 일은 네 가지뿐이다.
//   1. D2R 프로세스가 가진 "DiabloII Check For Other Instances" 이벤트 핸들을 닫아
//      다음 클라이언트가 뜰 수 있게 한다 (handle.exe와 같은 방식, 같은 사용자라 관리자 권한 불필요).
//   2. D2R 메인 창의 제목을 읽고 바꾼다.
//   3. D2R 메인 창의 위치를 읽고 옮긴다. (크기는 바꾸지 않는다)
//   4. 창을 앞으로 가져오거나 닫기(WM_CLOSE)를 요청한다. (런처 자신의 창 포함)
// 네트워크, 파일, 레지스트리 접근은 없다.

using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

public static class D2RNative
{
    public const string GuardName = "DiabloII Check For Other Instances";

    const uint PROCESS_DUP_HANDLE = 0x0040;
    const uint PROCESS_QUERY_INFORMATION = 0x0400;
    const uint DUPLICATE_CLOSE_SOURCE = 0x1;
    const uint DUPLICATE_SAME_ACCESS = 0x2;
    const int ProcessHandleInformation = 51;   // Windows 8 이상
    const int ObjectNameInformation = 1;
    const int ObjectTypeInformation = 2;
    const int STATUS_INFO_LENGTH_MISMATCH = unchecked((int)0xC0000004);
    const uint GW_OWNER = 4;
    const uint WM_CLOSE = 0x0010;
    const int SW_RESTORE = 9;

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll")]
    static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DuplicateHandle(IntPtr sourceProcess, IntPtr sourceHandle, IntPtr targetProcess,
                                       out IntPtr targetHandle, uint access, bool inherit, uint options);

    [DllImport("kernel32.dll", SetLastError = true, EntryPoint = "DuplicateHandle")]
    static extern bool DuplicateHandleNoTarget(IntPtr sourceProcess, IntPtr sourceHandle, IntPtr targetProcess,
                                               IntPtr targetHandle, uint access, bool inherit, uint options);

    [DllImport("ntdll.dll")]
    static extern int NtQueryInformationProcess(IntPtr process, int infoClass, IntPtr buffer, int length, out int returnLength);

    [DllImport("ntdll.dll")]
    static extern int NtQueryObject(IntPtr handle, int infoClass, IntPtr buffer, int length, out int returnLength);

    delegate bool EnumWindowsProc(IntPtr window, IntPtr param);

    [DllImport("user32.dll")]
    static extern bool EnumWindows(EnumWindowsProc callback, IntPtr param);

    [DllImport("user32.dll")]
    static extern uint GetWindowThreadProcessId(IntPtr window, out int pid);

    [DllImport("user32.dll")]
    static extern bool IsWindowVisible(IntPtr window);

    [DllImport("user32.dll")]
    static extern IntPtr GetWindow(IntPtr window, uint command);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    static extern int GetWindowTextLengthW(IntPtr window);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    static extern int GetWindowTextW(IntPtr window, StringBuilder text, int maxCount);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool SetWindowTextW(IntPtr window, string text);

    [DllImport("user32.dll")]
    static extern bool PostMessageW(IntPtr window, uint message, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll")]
    static extern bool IsIconic(IntPtr window);

    [DllImport("user32.dll")]
    static extern bool ShowWindow(IntPtr window, int command);

    [DllImport("user32.dll")]
    static extern bool SetForegroundWindow(IntPtr window);

    [DllImport("user32.dll")]
    static extern bool AllowSetForegroundWindow(int processId);

    /// <summary>
    /// 다른 프로세스가 창을 앞으로 가져올 수 있게 허락한다. 런처를 중복 실행했을 때,
    /// 사용자가 실행한 두 번째 프로세스가 이미 떠 있는 런처에 포그라운드 권한을 넘기는 데 쓴다.
    /// </summary>
    public static void AllowAnyForeground()
    {
        AllowSetForegroundWindow(-1);   // ASFW_ANY
    }

    // ---------------------------------------------------------------- 단일 실행 핸들

    /// <summary>
    /// pid 프로세스의 단일 실행 이벤트 핸들을 닫는다.
    /// 반환: 1 = 닫음, 0 = 아직 없음(게임이 막 시작됨), -1 = 실패(error에 사유).
    /// </summary>
    public static int CloseInstanceGuard(int pid, out string error)
    {
        error = null;
        if (IntPtr.Size != 8)
        {
            error = "64비트 PowerShell에서 실행해야 합니다.";
            return -1;
        }

        IntPtr process = OpenProcess(PROCESS_DUP_HANDLE | PROCESS_QUERY_INFORMATION, false, pid);
        if (process == IntPtr.Zero)
        {
            error = "OpenProcess 실패 (Win32 오류 " + Marshal.GetLastWin32Error() + ")";
            return -1;
        }

        try
        {
            List<HandleEntry> handles = ProcessHandles(process, out error);
            if (handles == null)
            {
                return -1;
            }

            // 같은 종류의 객체는 ObjectTypeIndex가 같으므로, Event 종류를 한 번 알아내면
            // 나머지 핸들은 커널에 묻지 않고 걸러낸다. (파이프 이름 조회는 멈출 수 있어 종류를 먼저 확인한다.)
            long eventType = -1;
            foreach (HandleEntry entry in handles)
            {
                if (eventType >= 0 && entry.TypeIndex != eventType)
                {
                    continue;
                }

                IntPtr local;
                if (!DuplicateHandle(process, entry.Value, GetCurrentProcess(), out local, 0, false, DUPLICATE_SAME_ACCESS))
                {
                    continue;
                }

                bool found = false;
                try
                {
                    bool isEvent = eventType >= 0 || QueryObjectString(local, ObjectTypeInformation) == "Event";
                    if (isEvent)
                    {
                        eventType = entry.TypeIndex;
                        string name = QueryObjectString(local, ObjectNameInformation);
                        found = name != null && name.EndsWith(GuardName, StringComparison.Ordinal);
                    }
                }
                finally
                {
                    CloseHandle(local);
                }

                if (!found)
                {
                    continue;
                }

                if (DuplicateHandleNoTarget(process, entry.Value, IntPtr.Zero, IntPtr.Zero, 0, false, DUPLICATE_CLOSE_SOURCE))
                {
                    return 1;
                }
                error = "핸들 닫기 실패 (Win32 오류 " + Marshal.GetLastWin32Error() + ")";
                return -1;
            }
            return 0;
        }
        finally
        {
            CloseHandle(process);
        }
    }

    struct HandleEntry
    {
        public IntPtr Value;
        public long TypeIndex;
    }

    // NtQueryInformationProcess(ProcessHandleInformation)의 결과(x64):
    //   헤더   : NumberOfHandles(8) Reserved(8)
    //   항목   : HandleValue(8) HandleCount(8) PointerCount(8) GrantedAccess(4) ObjectTypeIndex(4)
    //            HandleAttributes(4) Reserved(4)  = 40바이트
    static List<HandleEntry> ProcessHandles(IntPtr process, out string error)
    {
        error = null;
        int size = 64 * 1024;
        for (int attempt = 0; attempt < 8; attempt++)
        {
            IntPtr buffer = Marshal.AllocHGlobal(size);
            try
            {
                int needed;
                int status = NtQueryInformationProcess(process, ProcessHandleInformation, buffer, size, out needed);
                if (status == STATUS_INFO_LENGTH_MISMATCH)
                {
                    // 게임이 계속 핸들을 열고 있으므로 여유분을 더한다.
                    size = Math.Max(needed, size) + 16 * 1024;
                    continue;
                }
                if (status < 0)
                {
                    error = "NtQueryInformationProcess 실패 (0x" + status.ToString("X8") + ")";
                    return null;
                }

                long count = Marshal.ReadInt64(buffer, 0);
                List<HandleEntry> result = new List<HandleEntry>((int)count);
                for (long i = 0; i < count; i++)
                {
                    int offset = 16 + (int)(i * 40);
                    HandleEntry entry;
                    entry.Value = Marshal.ReadIntPtr(buffer, offset);
                    entry.TypeIndex = (uint)Marshal.ReadInt32(buffer, offset + 28);
                    result.Add(entry);
                }
                return result;
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
        error = "핸들 목록을 읽지 못했습니다.";
        return null;
    }

    // ObjectTypeInformation / ObjectNameInformation 결과는 모두 UNICODE_STRING으로 시작한다.
    //   x64 UNICODE_STRING: Length(2) MaximumLength(2) 패딩(4) Buffer(8)
    static string QueryObjectString(IntPtr handle, int infoClass)
    {
        int size = 1024;
        for (int attempt = 0; attempt < 3; attempt++)
        {
            IntPtr buffer = Marshal.AllocHGlobal(size);
            try
            {
                int needed;
                int status = NtQueryObject(handle, infoClass, buffer, size, out needed);
                if (status == STATUS_INFO_LENGTH_MISMATCH && needed > size)
                {
                    size = needed;
                    continue;
                }
                if (status < 0)
                {
                    return null;
                }
                int length = (ushort)Marshal.ReadInt16(buffer, 0);
                IntPtr text = Marshal.ReadIntPtr(buffer, 8);
                if (text == IntPtr.Zero || length == 0)
                {
                    return "";
                }
                return Marshal.PtrToStringUni(text, length / 2);
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
        return null;
    }

    // ---------------------------------------------------------------- 창

    // 보이고, 소유자가 없고, 제목이 있는 최상위 창 = 게임의 메인 창.
    static IntPtr MainWindow(int pid)
    {
        IntPtr found = IntPtr.Zero;
        EnumWindows(delegate (IntPtr window, IntPtr param)
        {
            int windowPid;
            GetWindowThreadProcessId(window, out windowPid);
            if (windowPid == pid && IsWindowVisible(window) && GetWindow(window, GW_OWNER) == IntPtr.Zero
                && GetWindowTextLengthW(window) > 0)
            {
                found = window;
                return false;
            }
            return true;
        }, IntPtr.Zero);
        return found;
    }

    /// <summary>메인 창 제목. 창이 아직 없으면 null.</summary>
    public static string MainWindowTitle(int pid)
    {
        IntPtr window = MainWindow(pid);
        if (window == IntPtr.Zero)
        {
            return null;
        }
        StringBuilder text = new StringBuilder(512);
        GetWindowTextW(window, text, text.Capacity);
        return text.ToString();
    }

    /// <summary>메인 창 제목을 바꾼다. 창이 아직 없으면 false.</summary>
    public static bool SetMainWindowTitle(int pid, string title)
    {
        IntPtr window = MainWindow(pid);
        return window != IntPtr.Zero && SetWindowTextW(window, title);
    }

    /// <summary>메인 창을 복원하고 앞으로 가져온다.</summary>
    public static bool Activate(int pid)
    {
        IntPtr window = MainWindow(pid);
        if (window == IntPtr.Zero)
        {
            return false;
        }
        if (IsIconic(window))
        {
            ShowWindow(window, SW_RESTORE);
        }
        return SetForegroundWindow(window);
    }

    /// <summary>메인 창에 WM_CLOSE를 보내 게임이 스스로 종료하게 한다.</summary>
    public static bool RequestClose(int pid)
    {
        IntPtr window = MainWindow(pid);
        return window != IntPtr.Zero && PostMessageW(window, WM_CLOSE, IntPtr.Zero, IntPtr.Zero);
    }

    // ---------------------------------------------------------------- 창 위치
    // 좌표는 모두 실제 화면 픽셀이고, 메인 모니터의 왼쪽 위가 (0, 0)이다.

    [StructLayout(LayoutKind.Sequential)]
    struct RECT
    {
        public int Left, Top, Right, Bottom;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct POINT
    {
        public int X, Y;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct MONITORINFO
    {
        public int Size;
        public RECT Monitor;
        public RECT Work;
        public uint Flags;
    }

    const uint SWP_NOSIZE = 0x0001;
    const uint SWP_NOZORDER = 0x0004;
    const uint SWP_NOACTIVATE = 0x0010;
    const uint SWP_ASYNCWINDOWPOS = 0x4000;   // 게임이 로딩 중이거나 응답이 없어도 런처가 함께 멈추지 않게
    const uint MONITOR_DEFAULTTONULL = 0;
    const uint MONITOR_DEFAULTTOPRIMARY = 1;
    const int CascadeStep = 40;   // 왼쪽 위로 모을 때 창마다 어긋나게 놓는 간격 (제목 표시줄이 모두 보이도록)
    const int PositionTolerance = 2;   // 배율 반올림 등으로 생기는 이 정도 차이는 같은 위치로 본다
    static readonly IntPtr DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE = new IntPtr(-3);
    static readonly IntPtr DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = new IntPtr(-4);

    [DllImport("user32.dll")]
    static extern bool GetWindowRect(IntPtr window, out RECT rect);

    [DllImport("user32.dll", SetLastError = true)]
    static extern bool SetWindowPos(IntPtr window, IntPtr insertAfter, int x, int y, int cx, int cy, uint flags);

    [DllImport("user32.dll")]
    static extern bool IsZoomed(IntPtr window);

    [DllImport("user32.dll")]
    static extern IntPtr MonitorFromPoint(POINT point, uint flags);

    [DllImport("user32.dll")]
    static extern bool GetMonitorInfoW(IntPtr monitor, ref MONITORINFO info);

    [DllImport("user32.dll")]
    static extern IntPtr SetThreadDpiAwarenessContext(IntPtr context);

    // PowerShell은 화면 배율(DPI)을 모르는 프로세스라, 그대로 두면 다른 프로세스 창의 좌표가 배율만큼 어긋난다.
    // 창 위치를 다루는 동안만 이 스레드를 모니터별 DPI 인식으로 바꿔 실제 화면 픽셀 좌표를 쓴다.
    static IntPtr EnterPhysicalCoordinates()
    {
        try
        {
            // V2는 Windows 10 1703부터. 1607은 V2를 모르면 NULL을 돌려주므로 V1으로 다시 시도한다.
            IntPtr previous = SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
            if (previous == IntPtr.Zero)
            {
                previous = SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE);
            }
            return previous;
        }
        catch (EntryPointNotFoundException)
        {
            return IntPtr.Zero;   // Windows 10 1607 이전: 바꾸지 않는다.
        }
    }

    static void LeavePhysicalCoordinates(IntPtr previous)
    {
        if (previous != IntPtr.Zero)
        {
            SetThreadDpiAwarenessContext(previous);
        }
    }

    // 메인 모니터에서 작업 표시줄을 뺀 영역의 왼쪽 위에서, slot번째 창 자리.
    static void OriginSlot(int slot, out int x, out int y)
    {
        POINT zero;
        zero.X = 0;
        zero.Y = 0;
        MONITORINFO info = new MONITORINFO();
        info.Size = Marshal.SizeOf(typeof(MONITORINFO));
        if (GetMonitorInfoW(MonitorFromPoint(zero, MONITOR_DEFAULTTOPRIMARY), ref info))
        {
            x = info.Work.Left;
            y = info.Work.Top;
        }
        else
        {
            x = 0;
            y = 0;
        }
        int step = Math.Max(0, slot) * CascadeStep;
        x += step;
        y += step;
    }

    /// <summary>
    /// 메인 창의 왼쪽 위 좌표.
    /// 반환: 1 = 읽음, 0 = 창이 아직 없음, -1 = 최소화·최대화 상태라 의미 없는 위치.
    /// </summary>
    public static int MainWindowPosition(int pid, out int x, out int y)
    {
        x = 0;
        y = 0;
        IntPtr window = MainWindow(pid);
        if (window == IntPtr.Zero)
        {
            return 0;
        }
        if (IsIconic(window) || IsZoomed(window))
        {
            return -1;
        }
        IntPtr previous = EnterPhysicalCoordinates();
        try
        {
            RECT rect;
            if (!GetWindowRect(window, out rect))
            {
                return 0;
            }
            x = rect.Left;
            y = rect.Top;
            return 1;
        }
        finally
        {
            LeavePhysicalCoordinates(previous);
        }
    }

    /// <summary>
    /// 메인 창을 (x, y)로 옮긴다. 크기는 그대로 둔다. originOnly이면 (x, y)는 무시하고 메인 모니터 왼쪽 위로 모은다.
    /// (x, y)에 모니터가 없으면(모니터를 떼었을 때 등) 메인 모니터 왼쪽 위의 slot번째 자리로 옮기고 fallback을 켜고 note에 적는다.
    /// 반환: 0 = 창이 아직 없음, 1 = 이미 그 위치, 2 = 옮기라고 요청함(비동기라 다음 호출로 확인), -1 = 옮기지 않음(note에 사유).
    /// </summary>
    public static int PlaceMainWindow(int pid, int x, int y, bool originOnly, int slot, out string note, out bool fallback)
    {
        note = null;
        fallback = false;
        IntPtr window = MainWindow(pid);
        if (window == IntPtr.Zero)
        {
            return 0;
        }
        if (IsIconic(window) || IsZoomed(window))
        {
            note = "창이 최소화 또는 최대화되어 있습니다.";
            return -1;
        }
        IntPtr previous = EnterPhysicalCoordinates();
        try
        {
            RECT rect;
            if (!GetWindowRect(window, out rect))
            {
                return 0;
            }
            if (originOnly)
            {
                OriginSlot(slot, out x, out y);
            }
            else
            {
                // 옮긴 뒤 제목 표시줄 가운데가 어느 모니터 위에 있어야 창을 잡아 끌 수 있다.
                POINT probe;
                probe.X = x + Math.Max(1, (rect.Right - rect.Left) / 2);
                probe.Y = y + 15;
                if (MonitorFromPoint(probe, MONITOR_DEFAULTTONULL) == IntPtr.Zero)
                {
                    note = "기억한 위치(" + x + ", " + y + ")에 모니터가 없어 메인 모니터 왼쪽 위로 옮깁니다.";
                    fallback = true;
                    OriginSlot(slot, out x, out y);
                }
            }
            if (Math.Abs(rect.Left - x) <= PositionTolerance && Math.Abs(rect.Top - y) <= PositionTolerance)
            {
                return 1;
            }
            if (!SetWindowPos(window, IntPtr.Zero, x, y, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_ASYNCWINDOWPOS))
            {
                note = "SetWindowPos 실패 (Win32 오류 " + Marshal.GetLastWin32Error() + ")";
                return -1;
            }
            return 2;
        }
        finally
        {
            LeavePhysicalCoordinates(previous);
        }
    }
}
