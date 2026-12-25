// ==WindhawkMod==
// @id              usb-volume-policy
// @name            USB Volume Policy
// @name:zh-CN      USB 存储卷策略
// @description     Skip storage metadata, link tracking and the Explorer Recycle Bin on USB volumes, including fixed disks.
// @description:zh-CN 按 USB 总线跳过存储服务元数据、链接跟踪和资源管理器回收站，包括显示为本地磁盘的 USB 卷。
// @version         1.1.0
// @author          CoderTCY
// @architecture    amd64
// @include         explorer.exe
// @include         svchost.exe
// @include         SearchIndexer.exe
// ==/WindhawkMod==

// ==WindhawkModReadme==
/*
# USB 存储卷策略（Windows 11 x64）

**注意：资源管理器在 USB 卷上删除文件时可能永久删除，不能从回收站还原。**
本模组不清理已有目录，不修改注册表，不停服务，也不拦截文件系统 API。

- Explorer：默认禁用 USB 回收站。打开“允许 USB 卷使用回收站”后，恢复 Windows 原有策略，
  不强制为可移动磁盘启用回收站。若资源管理器已缓存卷状态，请安全弹出后重新插入。
- StorSvc：需要新建 WPSettings.dat 时，只生成本次使用的内存标识。
- WSearch：用 Windows 已分配的卷 GUID 生成搜索标识，不创建 IndexerVolumeGuid。
- TrkWks：跳过 USB 卷的分布式链接跟踪初始化（tracking.log）。

使用前请断开目标盘。首次启用需联网解析微软符号。Windhawk 1.7 默认排除
SearchIndexer.exe；如需搜索服务分支，在 Windhawk 设置 → 高级设置 → 更多高级设置
→ 进程包含列表中单独加入 `%SystemRoot%\System32\SearchIndexer.exe`。
这会让 Windhawk 进入该系统进程，请勿全局放开关键进程。保存后重启 Windows，
再插入设备。开启模组日志可检查各模块加载和跳过记录。停用时撤销自己添加的包含项。

仅针对能识别为 USB 的非 Windows 卷。符号不匹配、设备查询失败、未加载本模组的进程、
内核驱动、卷影复制或其他备份软件仍可能写入。使用 USB 盘安装应用、依赖跨盘快捷方式
跟踪或回收站恢复时请停用。此模组不是写保护。
*/
// ==/WindhawkModReadme==

// ==WindhawkModSettings==
/*
- allowUsbRecycleBin: false
  $name: Allow the Recycle Bin on USB volumes
  $name:zh-CN: 允许 USB 卷使用回收站
  $description: Use Windows' normal Recycle Bin policy. When off, files deleted from USB volumes may be permanently lost.
  $description:zh-CN: 开启后由 Windows 决定是否使用回收站，可能生成 $RECYCLE.BIN。关闭时，删除的文件可能无法恢复。此选项不影响 System Volume Information。
*/
// ==/WindhawkModSettings==

#include <windhawk_utils.h>
#include <winioctl.h>
#include <atomic>
#include <cwchar>
#include <string_view>

namespace {
constexpr DWORD kShare = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
constexpr size_t kVolumeChars = 50;  // \\?\Volume{GUID}\ plus NUL
WCHAR windowsVolume[kVolumeChars];

STORAGE_BUS_TYPE DeviceBus(HANDLE device) {
    STORAGE_PROPERTY_QUERY query{StorageDeviceProperty, PropertyStandardQuery, {}};
    STORAGE_DEVICE_DESCRIPTOR descriptor{};
    DWORD bytes = 0;
    // Only the fixed header through BusType is needed, not the vendor strings.
    if (DeviceIoControl(device, IOCTL_STORAGE_QUERY_PROPERTY, &query, sizeof(query),
                        &descriptor, sizeof(descriptor), &bytes, nullptr) &&
        bytes >= offsetof(STORAGE_DEVICE_DESCRIPTOR, RawPropertiesLength)) {
        return descriptor.BusType;
    }
    return BusTypeUnknown;
}

bool UsbDevice(HANDLE volume) {
    auto bus = DeviceBus(volume);
    if (bus != BusTypeUnknown) return bus == BusTypeUsb;

    // Some volume stacks don't forward StorageDeviceProperty. Only fall back
    // to a physical disk when there is a single unambiguous extent.
    VOLUME_DISK_EXTENTS extents{};
    DWORD bytes = 0;
    if (!DeviceIoControl(volume, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, nullptr, 0,
                         &extents, sizeof(extents), &bytes, nullptr) ||
        bytes < sizeof(extents) || extents.NumberOfDiskExtents != 1) {
        return false;
    }
    WCHAR path[48];
    swprintf_s(path, L"\\\\.\\PhysicalDrive%lu", extents.Extents[0].DiskNumber);
    HANDLE disk = CreateFileW(path, 0, kShare, nullptr, OPEN_EXISTING, 0, nullptr);
    if (disk == INVALID_HANDLE_VALUE) return false;
    bus = DeviceBus(disk);
    CloseHandle(disk);
    return bus == BusTypeUsb;
}

// Return the same volume GUID that was checked, rather than looking up a
// potentially reassigned drive letter a second time. Never cache USB letters.
bool UsbVolume(PCWSTR root, WCHAR (&volume)[kVolumeChars]) {
    if (!root || !GetVolumeNameForVolumeMountPointW(root, volume, kVolumeChars) ||
        _wcsicmp(volume, windowsVolume) == 0) {
        return false;
    }
    size_t end = wcslen(volume) - 1;
    volume[end] = L'\0';  // Open the volume itself, not its root directory.
    HANDLE handle = CreateFileW(volume, 0, kShare, nullptr, OPEN_EXISTING, 0, nullptr);
    volume[end] = L'\\';
    if (handle == INVALID_HANDLE_VALUE) return false;
    bool usb = UsbDevice(handle);
    CloseHandle(handle);
    return usb;
}

using MetadataPath = HRESULT (*)(void*, int, DWORD, PWSTR);
using GenerateId = HRESULT (*)(void*, int, DWORD, BYTE*, BOOL);
using SetMetadata = HRESULT (*)(void*, int, DWORD);
MetadataPath getMetadataPath;
GenerateId generateId;
SetMetadata setMetadata;

HRESULT SetMetadataHook(void* service, int type, DWORD index) {
    WCHAR path[MAX_PATH], root[MAX_PATH], volume[kVolumeChars];
    if (SUCCEEDED(getMetadataPath(service, type, index, path)) &&
        GetVolumePathNameW(path, root, ARRAYSIZE(root)) && UsbVolume(root, volume)) {
        // The service already tried to read the old ID. Its normal setter
        // generates an 8-byte ID, updates its state, then persists that ID.
        Wh_Log(L"StorSvc: volatile storage ID for %s", volume);
        ULONGLONG id;
        return generateId(service, type, index, reinterpret_cast<BYTE*>(&id), TRUE);
    }
    return setMetadata(service, type, index);
}

using VolumeId = HRESULT (*)(void*, WCHAR, PWSTR, UINT);
using SanitizeId = HRESULT (*)(PCWSTR, PWSTR, UINT);
VolumeId volumeId;
SanitizeId sanitizeId;

HRESULT VolumeIdHook(void* getter, WCHAR drive, PWSTR output, UINT count) {
    WCHAR root[] = {drive, L':', L'\\', 0};
    WCHAR volume[kVolumeChars];
    if (!UsbVolume(root, volume)) return volumeId(getter, drive, output, count);

    // Use the indexer's own fallback for volumes without a writable GUID file.
    Wh_Log(L"WSearch: use mount manager ID for %s", volume);
    PWSTR guid = wcschr(volume, L'{');
    PWSTR end = wcsrchr(volume, L'}');
    if (!guid || !end) return E_INVALIDARG;
    end[1] = L'\0';
    return sanitizeId(guid, output, count);
}

using InitTracking = BOOL (*)(void*, PCWSTR, const void*, void*, SERVICE_STATUS_HANDLE);
InitTracking initTracking;

BOOL InitTrackingHook(void* self, PCWSTR path, const void* config, void* manager,
                      SERVICE_STATUS_HANDLE status) {
    WCHAR volume[kVolumeChars];
    if (UsbVolume(path, volume)) {
        Wh_Log(L"TrkWks: omit %s from the volume list", volume);
        return FALSE;
    }
    return initTracking(self, path, config, manager, status);
}

using AllowRecycle = BOOL (*)(PCWSTR);
AllowRecycle allowRecycle;
std::atomic_bool allowUsbRecycleBin{false};

void LoadRecycleSetting() {
    allowUsbRecycleBin.store(Wh_GetIntSetting(L"allowUsbRecycleBin") != 0,
                             std::memory_order_relaxed);
}

BOOL AllowRecycleHook(PCWSTR mount) {
    BOOL allowed = allowRecycle(mount);
    if (!allowed || allowUsbRecycleBin.load(std::memory_order_relaxed)) return allowed;

    // Shell accepts both "X:" and "X:\" (also directory mount points).
    WCHAR root[MAX_PATH + 1], volume[kVolumeChars];
    size_t length = wcslen(mount);
    if (length && length < MAX_PATH && mount[length - 1] != L'\\') {
        wmemcpy(root, mount, length);
        root[length] = L'\\';
        root[length + 1] = 0;
        mount = root;
    }
    if (!UsbVolume(mount, volume)) return allowed;
    Wh_Log(L"Explorer: exclude %s from Recycle Bin", volume);
    return FALSE;
}

// Hold references until Windhawk has removed the hooks. A shared service
// host can use both service DLLs, including before their ServiceMain runs.
HMODULE primaryModule, trackingModule;

template <size_t N>
bool HookService(HMODULE& module, PCWSTR name,
                 const WindhawkUtils::SYMBOL_HOOK (&hooks)[N]) {
    module = LoadLibraryExW(name, nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    WH_HOOK_SYMBOLS_OPTIONS options{sizeof(options), nullptr, TRUE, L""};
    bool ok = module && WindhawkUtils::HookSymbols(module, hooks, N, &options);
    Wh_Log(L"%s: %s", name, ok ? L"hooks ready" : L"module or symbols unavailable");
    return ok;
}

bool HookStorage() {
    const WindhawkUtils::SYMBOL_HOOK hooks[] = {
        {{L"?GetMetadataFilePath@StorageService@@IEAAJW4_STORAGE_DEVICE_TYPE@@KPEAG@Z"},
         &getMetadataPath},
        {{L"?GenerateStorageId@StorageService@@IEAAJW4_STORAGE_DEVICE_TYPE@@KPEAEH@Z"},
         &generateId},
        {{L"?SetStorageCardMetadata@StorageService@@IEAAJW4_STORAGE_DEVICE_TYPE@@K@Z"},
         &setMetadata, SetMetadataHook},
    };
    return HookService(primaryModule, L"storsvc.dll", hooks);
}

bool HookTracking() {
    const WindhawkUtils::SYMBOL_HOOK hooks[] = {
        {{L"?Initialize@CVolume@@QEAAHPEBGPEBVCTrkWksConfiguration@@PEAVCVolumeManager@@PEAUSERVICE_STATUS_HANDLE__@@@Z"},
         &initTracking, InitTrackingHook},
    };
    return HookService(trackingModule, L"trkwks.dll", hooks);
}

bool HookSearch() {
    const WindhawkUtils::SYMBOL_HOOK hooks[] = {
        {{L"?_SanitizedVolumeIdFromRawVolumeId@@YAJPEB_WPEA_WI@Z"}, &sanitizeId},
        {{L"?VolumeIdFromCurrentDriveLetter@CVolumeIdGetter@@UEAAJ_WPEA_WI@Z"},
         &volumeId, VolumeIdHook},
    };
    return HookService(primaryModule, L"mssrch.dll", hooks);
}

bool HookExplorer() {
    LoadRecycleSetting();
    primaryModule = LoadLibraryExW(L"windows.storage.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    auto target = primaryModule ? reinterpret_cast<AllowRecycle>(
        GetProcAddress(primaryModule, "AllowRecycleBinOnVolume")) : nullptr;
    bool ok = target && WindhawkUtils::SetFunctionHook(target, AllowRecycleHook, &allowRecycle);
    Wh_Log(L"Explorer: %s", ok ? L"hook ready" : L"AllowRecycleBinOnVolume unavailable");
    return ok;
}

enum class Host { Other, Explorer, Search, Storage, Tracking, Shared };

Host ServiceHost(std::wstring_view args) {
    // A dedicated -s switch takes precedence over the shared -k group.
    Host group = Host::Other;
    auto next = [&]() {
        size_t start = args.find_first_not_of(L" \t\"");
        if (start == args.npos) {
            args = {};
            return args;
        }
        args.remove_prefix(start);
        auto token = args.substr(0, args.find_first_of(L" \t\""));
        args.remove_prefix(token.size());
        return token;
    };
    while (!args.empty()) {
        auto option = next();
        if (option == L"-s" || option == L"-S") {
            auto service = next();
            if (service.size() == 7 && !_wcsnicmp(service.data(), L"StorSvc", 7)) return Host::Storage;
            if (service.size() == 6 && !_wcsnicmp(service.data(), L"TrkWks", 6)) return Host::Tracking;
            return Host::Other;
        }
        if (option == L"-k" || option == L"-K") {
            auto name = next();
            constexpr std::wstring_view target = L"LocalSystemNetworkRestricted";
            if (name.size() == target.size() && !_wcsnicmp(name.data(), target.data(), name.size()))
                group = Host::Shared;
        }
    }
    return group;
}

Host CurrentHost() {
    WCHAR exe[MAX_PATH];
    DWORD length = GetModuleFileNameW(nullptr, exe, ARRAYSIZE(exe));
    if (!length || length >= ARRAYSIZE(exe)) return Host::Other;
    PCWSTR base = wcsrchr(exe, L'\\');
    base = base ? base + 1 : exe;
    if (!_wcsicmp(base, L"explorer.exe")) return Host::Explorer;
    if (!_wcsicmp(base, L"SearchIndexer.exe")) return Host::Search;
    if (!_wcsicmp(base, L"svchost.exe")) return ServiceHost(GetCommandLineW());
    return Host::Other;
}

void ReleaseModules() {
    if (trackingModule) FreeLibrary(trackingModule);
    if (primaryModule) FreeLibrary(primaryModule);
    trackingModule = primaryModule = nullptr;
}
}  // namespace

BOOL Wh_ModInit() {
    Host host = CurrentHost();
    if (host == Host::Other) return FALSE;

    WCHAR windows[MAX_PATH], root[MAX_PATH];
    UINT length = GetSystemWindowsDirectoryW(windows, ARRAYSIZE(windows));
    if (!length || length >= ARRAYSIZE(windows) ||
        !GetVolumePathNameW(windows, root, ARRAYSIZE(root)) ||
        !GetVolumeNameForVolumeMountPointW(root, windowsVolume, kVolumeChars)) {
        Wh_Log(L"Can't identify the Windows volume; not hooking");
        return FALSE;
    }

    bool ok = false;
    switch (host) {
        case Host::Explorer: ok = HookExplorer(); break;
        case Host::Search: ok = HookSearch(); break;
        case Host::Storage: ok = HookStorage(); break;
        case Host::Tracking: ok = HookTracking(); break;
        case Host::Shared:
            ok = HookStorage();
            if (HookTracking()) ok = true;
            break;
        case Host::Other: break;
    }
    if (!ok) ReleaseModules();
    return ok;
}

void Wh_ModSettingsChanged() {
    if (allowRecycle) LoadRecycleSetting();
}

void Wh_ModUninit() {
    ReleaseModules();
}
