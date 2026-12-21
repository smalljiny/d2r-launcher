// D2R 런처의 계정 정보 보호: Windows Hello(PIN/지문)로 잠긴 키.
// PowerShell 5.1의 Add-Type(.NET Framework csc, C# 5)로 컴파일되므로 최신 C# 문법은 쓰지 않는다.
//
// 구조
//   1. Windows Hello 전용 키 저장소(Microsoft Passport Key Storage Provider)에 RSA 키를 하나 만든다.
//      이 키의 개인 키는 TPM(또는 Hello가 보호하는 저장소) 밖으로 나오지 않고,
//      복호화할 때마다 Windows Hello 확인(PIN/지문)을 거쳐야 한다.
//   2. 무작위 32바이트 마스터 키를 이 RSA 키로 감싸서(암호화해서) 파일에 둔다. 감쌀 때는 확인이 필요 없다.
//   3. 런처를 열 때 한 번 Hello 확인으로 마스터 키를 풀어 메모리에 두고,
//      토큰과 비밀번호는 마스터 키로 AES-256-CBC + HMAC-SHA256 암호화한다.
//
// Passport 키 저장소의 세부 규칙(키 이름 형식, 속성, PKCS#1 패딩, 재시도할 오류)은
// KeePassWinHello(https://github.com/sirAndros/KeePassWinHello)의 구현을 따랐다.
// 네트워크, 파일, 레지스트리 접근은 없다.

using System;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;

public class D2RHelloException : Exception
{
    public readonly int Code;

    public D2RHelloException(string message, int code) : base(message)
    {
        Code = code;
        HResult = code;
    }

    /// <summary>사용자가 Windows Hello 확인 창을 취소했다.</summary>
    public bool Cancelled
    {
        get { return Code == D2RHello.NTE_USER_CANCELLED || Code == D2RHello.ERROR_CANCELLED; }
    }

    /// <summary>Hello 키가 없다 (PIN 재설정, 다른 PC 등).</summary>
    public bool NoKey
    {
        get { return Code == D2RHello.NTE_NO_KEY || Code == D2RHello.NTE_BAD_KEYSET; }
    }

    /// <summary>감싼 데이터가 이 키로 풀리지 않는다 (vault.json 손상, 다른 키로 감싼 값).</summary>
    public bool BadData
    {
        get { return Code == D2RHello.NTE_BAD_DATA; }
    }
}

public static class D2RHello
{
    const string ProviderName = "Microsoft Passport Key Storage Provider";
    const string AppName = "D2RLauncher";

    const string NCRYPT_LENGTH_PROPERTY = "Length";
    const string NCRYPT_KEY_USAGE_PROPERTY = "Key Usage";
    const string NCRYPT_NGC_CACHE_TYPE_PROPERTY = "NgcCacheType";
    const string NCRYPT_NGC_CACHE_TYPE_PROPERTY_DEPRECATED = "NgcCacheTypeProperty";
    const string NCRYPT_PIN_CACHE_IS_GESTURE_REQUIRED_PROPERTY = "PinCacheIsGestureRequired";
    const string NCRYPT_WINDOW_HANDLE_PROPERTY = "HWND Handle";
    const string NCRYPT_USE_CONTEXT_PROPERTY = "Use Context";

    const int NCRYPT_ALLOW_DECRYPT_FLAG = 0x1;
    const int NCRYPT_ALLOW_SIGNING_FLAG = 0x2;
    const int NCRYPT_ALLOW_KEY_IMPORT_FLAG = 0x8;
    const int NCRYPT_NGC_CACHE_TYPE_PROPERTY_AUTH_MANDATORY_FLAG = 0x1;
    const int NCRYPT_PAD_PKCS1_FLAG = 0x2;
    const int NCRYPT_SILENT_FLAG = 0x40;
    const int NCRYPT_OVERWRITE_KEY_FLAG = 0x80;

    public const int NTE_USER_CANCELLED = unchecked((int)0x80090036);
    public const int ERROR_CANCELLED = unchecked((int)0x800704C7);
    public const int NTE_NO_KEY = unchecked((int)0x8009000D);
    public const int NTE_BAD_KEYSET = unchecked((int)0x80090016);
    public const int NTE_BAD_DATA = unchecked((int)0x80090005);
    const int NTE_INVALID_HANDLE = unchecked((int)0x80090026);
    const int TPM_20_E_HANDLE = unchecked((int)0x8028008B);
    const int TPM_20_E_SIZE = unchecked((int)0x80280095);
    const int TPM_20_E_159 = unchecked((int)0x80280159);
    const int WINBIO_E_DATA_PROTECTION_FAILURE = unchecked((int)0x80098046);

    const int SM_REMOTESESSION = 0x1000;
    const int ASFW_ANY = -1;
    const string SealPrefix = "hello:v1:";

    [DllImport("cryptngc.dll", CharSet = CharSet.Unicode)]
    static extern int NgcGetDefaultDecryptionKeyName(string sid, int reserved1, int reserved2, out IntPtr keyName);

    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
    static extern int NCryptOpenStorageProvider(out IntPtr provider, string providerName, int flags);

    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
    static extern int NCryptOpenKey(IntPtr provider, out IntPtr key, string keyName, int legacyKeySpec, int flags);

    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
    static extern int NCryptCreatePersistedKey(IntPtr provider, out IntPtr key, string algorithm, string keyName, int legacyKeySpec, int flags);

    [DllImport("ncrypt.dll")]
    static extern int NCryptFinalizeKey(IntPtr key, int flags);

    [DllImport("ncrypt.dll")]
    static extern int NCryptFreeObject(IntPtr handle);

    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
    static extern int NCryptSetProperty(IntPtr handle, string property, byte[] input, int inputLength, int flags);

    [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
    static extern int NCryptGetProperty(IntPtr handle, string property, out int output, int outputLength, out int resultLength, int flags);

    [DllImport("ncrypt.dll")]
    static extern int NCryptEncrypt(IntPtr key, byte[] input, int inputLength, IntPtr padding, byte[] output, int outputLength, out int resultLength, int flags);

    [DllImport("ncrypt.dll")]
    static extern int NCryptDecrypt(IntPtr key, byte[] input, int inputLength, IntPtr padding, byte[] output, int outputLength, out int resultLength, int flags);

    [DllImport("user32.dll")]
    static extern int GetSystemMetrics(int index);

    [DllImport("user32.dll")]
    static extern bool AllowSetForegroundWindow(int processId);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    static extern IntPtr FindWindowExW(IntPtr parent, IntPtr childAfter, string className, string windowName);

    [DllImport("user32.dll")]
    static extern bool IsWindowVisible(IntPtr window);

    [DllImport("user32.dll")]
    static extern bool SetForegroundWindow(IntPtr window);

    static string Sid
    {
        get
        {
            using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
            {
                return identity.User.Value;
            }
        }
    }

    // KeePassWinHello와 같은 형식: "<SID>//<도메인>/<하위 도메인>/<이름>"
    static string KeyName
    {
        get { return Sid + "//" + AppName + "//" + AppName; }
    }

    static void Check(int status, string what)
    {
        if (status < 0)
        {
            throw new D2RHelloException(what + " 실패 (0x" + status.ToString("X8") + ")", status);
        }
    }

    // ---------------------------------------------------------------- 상태

    /// <summary>Windows Hello를 쓸 수 없는 이유. 쓸 수 있으면 null.</summary>
    public static string UnavailableReason()
    {
        if (Environment.OSVersion.Version.Major < 10)
        {
            return "Windows 10 이상이 필요합니다.";
        }
        if (GetSystemMetrics(SM_REMOTESESSION) != 0)
        {
            return "원격 데스크톱으로 접속한 상태에서는 Windows Hello를 쓸 수 없습니다. 이 PC 앞에서 직접 런처를 여세요.";
        }
        try
        {
            // 돌려받는 문자열의 해제 방법이 문서화되어 있지 않아 해제하지 않는다 (프로세스당 한두 번 호출).
            IntPtr name;
            int status = NgcGetDefaultDecryptionKeyName(Sid, 0, 0, out name);
            if (status < 0 || name == IntPtr.Zero || string.IsNullOrEmpty(Marshal.PtrToStringUni(name)))
            {
                return "Windows Hello PIN이 설정되어 있지 않습니다. 설정 → 계정 → 로그인 옵션에서 PIN을 추가하세요.";
            }
        }
        catch (DllNotFoundException)
        {
            return "이 Windows에는 Windows Hello 구성 요소가 없습니다.";
        }
        catch (EntryPointNotFoundException)
        {
            return "이 Windows에는 Windows Hello 구성 요소가 없습니다.";
        }
        return null;
    }

    /// <summary>Hello 키 상태: 1 = 있음, 0 = 없음, -1 = 있지만 조건(확인 필수, 가져오기 불가)을 만족하지 않음.</summary>
    public static int KeyState()
    {
        IntPtr provider = OpenProvider();
        try
        {
            IntPtr key;
            int status = NCryptOpenKey(provider, out key, KeyName, 0, 0);
            if (status == NTE_NO_KEY || status == NTE_BAD_KEYSET)
            {
                return 0;
            }
            Check(status, "Hello 키 열기");
            try
            {
                return VerifyIntegrity(key) ? 1 : -1;
            }
            finally
            {
                NCryptFreeObject(key);
            }
        }
        finally
        {
            NCryptFreeObject(provider);
        }
    }

    static IntPtr OpenProvider()
    {
        IntPtr provider;
        Check(NCryptOpenStorageProvider(out provider, ProviderName, 0), "Windows Hello 키 저장소 열기");
        return provider;
    }

    // 누군가 가져온(import) 키이거나, 사용할 때 Hello 확인이 필수가 아닌 키라면 믿지 않는다.
    static bool VerifyIntegrity(IntPtr key)
    {
        int length;
        int usage;
        Check(NCryptGetProperty(key, NCRYPT_KEY_USAGE_PROPERTY, out usage, 4, out length, 0), "키 용도 확인");
        if ((usage & NCRYPT_ALLOW_KEY_IMPORT_FLAG) != 0)
        {
            return false;
        }

        int cacheType;
        int status = NCryptGetProperty(key, NCRYPT_NGC_CACHE_TYPE_PROPERTY, out cacheType, 4, out length, 0);
        if (status < 0)
        {
            Check(NCryptGetProperty(key, NCRYPT_NGC_CACHE_TYPE_PROPERTY_DEPRECATED, out cacheType, 4, out length, 0), "키 확인 방식 확인");
        }
        return cacheType == NCRYPT_NGC_CACHE_TYPE_PROPERTY_AUTH_MANDATORY_FLAG;
    }

    // ---------------------------------------------------------------- 키 만들기 / 지우기

    /// <summary>Hello 키를 새로 만든다 (기존 키는 덮어씀). Windows Hello 확인 창이 뜬다.</summary>
    public static void CreateKey(IntPtr ownerWindow, string message)
    {
        IntPtr provider = OpenProvider();
        IntPtr key = IntPtr.Zero;
        try
        {
            Check(NCryptCreatePersistedKey(provider, out key, "RSA", KeyName, 0, NCRYPT_OVERWRITE_KEY_FLAG), "Hello 키 만들기");
            SetInt(key, NCRYPT_LENGTH_PROPERTY, 2048);
            SetInt(key, NCRYPT_KEY_USAGE_PROPERTY, NCRYPT_ALLOW_DECRYPT_FLAG | NCRYPT_ALLOW_SIGNING_FLAG);
            byte[] cacheType = BitConverter.GetBytes(NCRYPT_NGC_CACHE_TYPE_PROPERTY_AUTH_MANDATORY_FLAG);
            if (NCryptSetProperty(key, NCRYPT_NGC_CACHE_TYPE_PROPERTY, cacheType, cacheType.Length, 0) < 0)
            {
                Check(NCryptSetProperty(key, NCRYPT_NGC_CACHE_TYPE_PROPERTY_DEPRECATED, cacheType, cacheType.Length, 0), "키 확인 방식 설정");
            }
            ApplyUiContext(key, ownerWindow, message);

            using (BringPromptToFront())
            {
                Check(NCryptFinalizeKey(key, 0), "Hello 키 만들기");
            }
        }
        finally
        {
            if (key != IntPtr.Zero)
            {
                NCryptFreeObject(key);
            }
            NCryptFreeObject(provider);
        }
    }

    static void SetInt(IntPtr key, string property, int value)
    {
        byte[] bytes = BitConverter.GetBytes(value);
        Check(NCryptSetProperty(key, property, bytes, bytes.Length, 0), property + " 설정");
    }

    static void ApplyUiContext(IntPtr key, IntPtr ownerWindow, string message)
    {
        if (ownerWindow != IntPtr.Zero)
        {
            byte[] handle = BitConverter.GetBytes(ownerWindow.ToInt64());
            int status = NCryptSetProperty(key, NCRYPT_WINDOW_HANDLE_PROPERTY, handle, handle.Length, 0);
            if (status < 0 && status != NTE_BAD_DATA)
            {
                Check(status, "확인 창 부모 설정");
            }
        }
        if (!string.IsNullOrEmpty(message))
        {
            byte[] text = Encoding.Unicode.GetBytes(message + "\0");
            Check(NCryptSetProperty(key, NCRYPT_USE_CONTEXT_PROPERTY, text, text.Length, 0), "확인 창 안내 문구 설정");
        }
    }

    // Windows 보안 확인 창이 런처 뒤에 뜨는 경우가 있어, 잠시 찾아서 앞으로 가져온다.
    // 창 제목은 언어마다 다르므로 클래스 이름으로만 찾고, 숨겨진 채 미리 만들어진 창은 건너뛴다.
    static IntPtr FindVisiblePrompt()
    {
        IntPtr window = IntPtr.Zero;
        while ((window = FindWindowExW(IntPtr.Zero, window, "Credential Dialog Xaml Host", null)) != IntPtr.Zero)
        {
            if (IsWindowVisible(window))
            {
                return window;
            }
        }
        return IntPtr.Zero;
    }

    sealed class StopFlag : IDisposable
    {
        public volatile bool Stopped;
        public void Dispose() { Stopped = true; }
    }

    static IDisposable BringPromptToFront()
    {
        StopFlag done = new StopFlag();
        AllowSetForegroundWindow(ASFW_ANY);
        Thread thread = new Thread(delegate ()
        {
            for (int i = 0; i < 40 && !done.Stopped; i++)
            {
                IntPtr window = FindVisiblePrompt();
                if (window != IntPtr.Zero)
                {
                    SetForegroundWindow(window);
                    return;
                }
                Thread.Sleep(100);
            }
        });
        thread.IsBackground = true;
        thread.Start();
        return done;
    }

    // ---------------------------------------------------------------- 마스터 키 감싸기 / 풀기

    /// <summary>Hello 키의 공개 키로 데이터를 감싼다. 확인 창은 뜨지 않는다.</summary>
    public static byte[] Wrap(byte[] data)
    {
        for (int attempt = 0; ; attempt++)
        {
            try
            {
                return WrapOnce(data);
            }
            catch (D2RHelloException e)
            {
                bool transient = e.Code == NTE_BAD_KEYSET || e.Code == NTE_INVALID_HANDLE || e.Code == ERROR_CANCELLED;
                if (!transient || attempt >= 2)
                {
                    throw;
                }
                Thread.Sleep(300);
            }
        }
    }

    static byte[] WrapOnce(byte[] data)
    {
        IntPtr provider = OpenProvider();
        try
        {
            IntPtr key;
            Check(NCryptOpenKey(provider, out key, KeyName, 0, NCRYPT_SILENT_FLAG), "Hello 키 열기");
            try
            {
                if (!VerifyIntegrity(key))
                {
                    throw new D2RHelloException("Hello 키가 조건을 만족하지 않습니다. 키를 다시 만들어야 합니다.", NTE_BAD_KEYSET);
                }
                int length;
                Check(NCryptEncrypt(key, data, data.Length, IntPtr.Zero, null, 0, out length, NCRYPT_PAD_PKCS1_FLAG), "마스터 키 감싸기");
                byte[] output = new byte[length];
                Check(NCryptEncrypt(key, data, data.Length, IntPtr.Zero, output, output.Length, out length, NCRYPT_PAD_PKCS1_FLAG), "마스터 키 감싸기");
                return output;
            }
            finally
            {
                NCryptFreeObject(key);
            }
        }
        finally
        {
            NCryptFreeObject(provider);
        }
    }

    /// <summary>감싼 데이터를 푼다. Windows Hello 확인 창이 뜬다.</summary>
    public static byte[] Unwrap(byte[] data, IntPtr ownerWindow, string message)
    {
        for (int attempt = 0; ; attempt++)
        {
            try
            {
                return UnwrapOnce(data, ownerWindow, message);
            }
            catch (D2RHelloException e)
            {
                bool transient = e.Code == TPM_20_E_HANDLE || e.Code == TPM_20_E_SIZE || e.Code == TPM_20_E_159
                                 || e.Code == WINBIO_E_DATA_PROTECTION_FAILURE;
                if (!transient || attempt >= 2)
                {
                    throw;
                }
                Thread.Sleep(300);
            }
        }
    }

    static byte[] UnwrapOnce(byte[] data, IntPtr ownerWindow, string message)
    {
        IntPtr provider = OpenProvider();
        try
        {
            IntPtr key;
            Check(NCryptOpenKey(provider, out key, KeyName, 0, 0), "Hello 키 열기");
            try
            {
                if (!VerifyIntegrity(key))
                {
                    throw new D2RHelloException("Hello 키가 조건을 만족하지 않습니다. 키를 다시 만들어야 합니다.", NTE_BAD_KEYSET);
                }
                ApplyUiContext(key, ownerWindow, message);
                SetInt(key, NCRYPT_PIN_CACHE_IS_GESTURE_REQUIRED_PROPERTY, 1);   // 캐시된 PIN으로 조용히 풀리지 않게

                byte[] output = new byte[512];
                int length;
                using (BringPromptToFront())
                {
                    Check(NCryptDecrypt(key, data, data.Length, IntPtr.Zero, output, output.Length, out length, NCRYPT_PAD_PKCS1_FLAG), "Windows Hello 확인");
                }
                byte[] result = new byte[length];
                Buffer.BlockCopy(output, 0, result, 0, length);
                Array.Clear(output, 0, output.Length);
                return result;
            }
            finally
            {
                NCryptFreeObject(key);
            }
        }
        finally
        {
            NCryptFreeObject(provider);
        }
    }

    // ---------------------------------------------------------------- 계정 정보 암호화 (마스터 키)

    public static byte[] NewMasterKey()
    {
        byte[] key = new byte[32];
        using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider())
        {
            rng.GetBytes(key);
        }
        return key;
    }

    public static bool IsSealed(string value)
    {
        return value != null && value.StartsWith(SealPrefix, StringComparison.Ordinal);
    }

    static byte[] SubKey(byte[] master, string label)
    {
        using (HMACSHA256 hmac = new HMACSHA256(master))
        {
            return hmac.ComputeHash(Encoding.ASCII.GetBytes(label));
        }
    }

    static RijndaelManaged NewAes(byte[] key)
    {
        RijndaelManaged aes = new RijndaelManaged();
        aes.KeySize = 256;
        aes.BlockSize = 128;
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.PKCS7;
        aes.Key = key;
        return aes;
    }

    /// <summary>평문을 "hello:v1:" + base64(IV | 암호문 | HMAC)로 암호화한다.</summary>
    public static string Seal(byte[] master, string plain)
    {
        byte[] encKey = SubKey(master, "D2RLauncher enc v1");
        byte[] macKey = SubKey(master, "D2RLauncher mac v1");
        byte[] text = Encoding.UTF8.GetBytes(plain);
        try
        {
            using (RijndaelManaged aes = NewAes(encKey))
            {
                aes.GenerateIV();
                byte[] cipher;
                using (ICryptoTransform encryptor = aes.CreateEncryptor())
                {
                    cipher = encryptor.TransformFinalBlock(text, 0, text.Length);
                }
                byte[] body = new byte[16 + cipher.Length];
                Buffer.BlockCopy(aes.IV, 0, body, 0, 16);
                Buffer.BlockCopy(cipher, 0, body, 16, cipher.Length);
                byte[] mac;
                using (HMACSHA256 hmac = new HMACSHA256(macKey))
                {
                    mac = hmac.ComputeHash(body);
                }
                byte[] all = new byte[body.Length + mac.Length];
                Buffer.BlockCopy(body, 0, all, 0, body.Length);
                Buffer.BlockCopy(mac, 0, all, body.Length, mac.Length);
                return SealPrefix + Convert.ToBase64String(all);
            }
        }
        finally
        {
            Array.Clear(text, 0, text.Length);
            Array.Clear(encKey, 0, encKey.Length);
            Array.Clear(macKey, 0, macKey.Length);
        }
    }

    /// <summary>Seal로 암호화한 값을 푼다. 변조되었거나 다른 키로 암호화된 값이면 예외.</summary>
    public static string Open(byte[] master, string sealedValue)
    {
        if (!IsSealed(sealedValue))
        {
            throw new CryptographicException("Windows Hello로 보호된 값이 아닙니다.");
        }
        byte[] all = Convert.FromBase64String(sealedValue.Substring(SealPrefix.Length));
        if (all.Length < 16 + 16 + 32)
        {
            throw new CryptographicException("저장된 값이 손상되었습니다.");
        }
        byte[] encKey = SubKey(master, "D2RLauncher enc v1");
        byte[] macKey = SubKey(master, "D2RLauncher mac v1");
        try
        {
            int bodyLength = all.Length - 32;
            byte[] expected;
            using (HMACSHA256 hmac = new HMACSHA256(macKey))
            {
                expected = hmac.ComputeHash(all, 0, bodyLength);
            }
            int diff = 0;
            for (int i = 0; i < 32; i++)
            {
                diff |= expected[i] ^ all[bodyLength + i];
            }
            if (diff != 0)
            {
                throw new CryptographicException("저장된 값이 손상되었거나 다른 키로 암호화되었습니다.");
            }

            using (RijndaelManaged aes = NewAes(encKey))
            {
                byte[] iv = new byte[16];
                Buffer.BlockCopy(all, 0, iv, 0, 16);
                aes.IV = iv;
                using (ICryptoTransform decryptor = aes.CreateDecryptor())
                {
                    byte[] text = decryptor.TransformFinalBlock(all, 16, bodyLength - 16);
                    try
                    {
                        return Encoding.UTF8.GetString(text);
                    }
                    finally
                    {
                        Array.Clear(text, 0, text.Length);
                    }
                }
            }
        }
        finally
        {
            Array.Clear(encKey, 0, encKey.Length);
            Array.Clear(macKey, 0, macKey.Length);
        }
    }
}
