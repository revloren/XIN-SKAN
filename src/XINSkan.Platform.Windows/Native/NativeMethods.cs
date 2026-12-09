using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32.SafeHandles;

namespace XINSkan.Platform.Windows.Native;

/// <summary>
/// Every Win32 import of XIN SKAN. Deliberately small: no WriteFile, DeleteFile, MoveFile, SetFileTime,
/// RegSetValue or service/process control is imported anywhere in the product. SecurityTests verify that
/// no other assembly declares P/Invoke methods.
/// </summary>
[SupportedOSPlatform("windows")]
internal static partial class NativeMethods
{
    internal const uint GenericRead = 0x8000_0000;
    internal const uint FileShareRead = 0x1;
    internal const uint FileShareWrite = 0x2;
    internal const uint FileShareDelete = 0x4;
    internal const uint OpenExisting = 3;
    internal const uint FileFlagBackupSemantics = 0x0200_0000;
    internal const uint FileFlagSequentialScan = 0x0800_0000;

    /// <summary>Read sharing for all three modes so XIN SKAN never blocks the investigated system's own writers.</summary>
    internal const uint ShareAll = FileShareRead | FileShareWrite | FileShareDelete;

    internal const int ErrorFileNotFound = 2;
    internal const int ErrorPathNotFound = 3;

    /// <summary>BY_HANDLE_FILE_INFORMATION: FILETIME members are two DWORDs, so the struct is 4-byte packed (52 bytes).</summary>
    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    internal struct ByHandleFileInformation
    {
        public uint FileAttributes;
        public ulong CreationTime;
        public ulong LastAccessTime;
        public ulong LastWriteTime;
        public uint VolumeSerialNumber;
        public uint FileSizeHigh;
        public uint FileSizeLow;
        public uint NumberOfLinks;
        public uint FileIndexHigh;
        public uint FileIndexLow;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct WintrustFileInfo
    {
        public uint StructSize;
        public IntPtr FilePath;
        public IntPtr FileHandle;
        public IntPtr KnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct WintrustData
    {
        public uint StructSize;
        public IntPtr PolicyCallbackData;
        public IntPtr SipClientData;
        public uint UiChoice;
        public uint RevocationChecks;
        public uint UnionChoice;
        public IntPtr File;
        public uint StateAction;
        public IntPtr StateData;
        public IntPtr UrlReference;
        public uint ProviderFlags;
        public uint UiContext;
        public IntPtr SignatureSettings;
    }

    [LibraryImport("kernel32.dll", EntryPoint = "CreateFileW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    internal static partial SafeFileHandle CreateFile(
        string fileName,
        uint desiredAccess,
        uint shareMode,
        IntPtr securityAttributes,
        uint creationDisposition,
        uint flagsAndAttributes,
        IntPtr templateFile);

    [LibraryImport("kernel32.dll", EntryPoint = "DeviceIoControl", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static unsafe partial bool DeviceIoControl(
        SafeFileHandle device,
        uint ioControlCode,
        void* inBuffer,
        uint inBufferSize,
        void* outBuffer,
        uint outBufferSize,
        out uint bytesReturned,
        IntPtr overlapped);

    [LibraryImport("kernel32.dll", EntryPoint = "GetFileInformationByHandle", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static unsafe partial bool GetFileInformationByHandle(SafeFileHandle file, ByHandleFileInformation* information);

    /// <summary>Verifies an embedded Authenticode signature. Called only with revocation checks off and cache-only URL retrieval.</summary>
    [LibraryImport("wintrust.dll", EntryPoint = "WinVerifyTrust")]
    internal static unsafe partial int WinVerifyTrust(IntPtr window, Guid* action, WintrustData* data);

    [LibraryImport("kernel32.dll", EntryPoint = "GetVolumeInformationW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static unsafe partial bool GetVolumeInformation(
        string rootPathName,
        char* volumeNameBuffer,
        uint volumeNameSize,
        out uint volumeSerialNumber,
        out uint maximumComponentLength,
        out uint fileSystemFlags,
        char* fileSystemNameBuffer,
        uint fileSystemNameSize);

    /// <summary>Reads key metadata only (here: the last write time). Read access; changes nothing.</summary>
    [LibraryImport("advapi32.dll", EntryPoint = "RegQueryInfoKeyW")]
    internal static unsafe partial int RegQueryInfoKey(
        Microsoft.Win32.SafeHandles.SafeRegistryHandle key,
        char* className,
        uint* classNameLength,
        IntPtr reserved,
        uint* subKeys,
        uint* maxSubKeyLength,
        uint* maxClassLength,
        uint* values,
        uint* maxValueNameLength,
        uint* maxValueLength,
        uint* securityDescriptorLength,
        long* lastWriteTime);

    /// <summary>Maps a drive letter to its NT device path (\Device\HarddiskVolumeN). Query only.</summary>
    [LibraryImport("kernel32.dll", EntryPoint = "QueryDosDeviceW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    internal static unsafe partial uint QueryDosDevice(string deviceName, char* targetPath, uint max);

    /// <summary>Opens a query over one event log channel (Windows Event Log API). Read only.</summary>
    [LibraryImport("wevtapi.dll", EntryPoint = "EvtQuery", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    internal static partial EventLog.EvtHandle EvtQuery(nint session, string path, string query, uint flags);

    /// <summary>Takes the next events of a query.</summary>
    [LibraryImport("wevtapi.dll", EntryPoint = "EvtNext", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static unsafe partial bool EvtNext(EventLog.EvtHandle resultSet, uint eventsSize, nint* events, uint timeout, uint flags, out uint returned);

    /// <summary>Renders an event as XML into a caller buffer.</summary>
    [LibraryImport("wevtapi.dll", EntryPoint = "EvtRender", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static unsafe partial bool EvtRender(nint context, EventLog.EvtHandle fragment, uint flags, uint bufferSize, char* buffer, out uint bufferUsed, out uint propertyCount);

    [LibraryImport("wevtapi.dll", EntryPoint = "EvtClose", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool EvtClose(nint handle);

    /// <summary>PROCESS_QUERY_LIMITED_INFORMATION: image name and times only; no memory, no control.</summary>
    internal const uint ProcessQueryLimitedInformation = 0x1000;

    [LibraryImport("iphlpapi.dll", EntryPoint = "GetExtendedTcpTable")]
    internal static partial uint GetExtendedTcpTable(IntPtr table, ref int size, [MarshalAs(UnmanagedType.Bool)] bool order, int addressFamily, int tableClass, uint reserved);

    [LibraryImport("iphlpapi.dll", EntryPoint = "GetExtendedUdpTable")]
    internal static partial uint GetExtendedUdpTable(IntPtr table, ref int size, [MarshalAs(UnmanagedType.Bool)] bool order, int addressFamily, int tableClass, uint reserved);

    [LibraryImport("kernel32.dll", EntryPoint = "OpenProcess", SetLastError = true)]
    internal static partial SafeProcessHandle OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inheritHandle, uint processId);

    [LibraryImport("kernel32.dll", EntryPoint = "QueryFullProcessImageNameW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool QueryFullProcessImageNameW(SafeProcessHandle process, uint flags, [Out] char[] name, ref int size);

    [LibraryImport("kernel32.dll", EntryPoint = "GetProcessTimes", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool GetProcessTimes(SafeProcessHandle process, out long creation, out long exit, out long kernel, out long user);
}
