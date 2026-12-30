// Read only the local update task. No localized output parsing or task launch.
#define _WIN32_WINNT 0x0601
#define COBJMACROS
#include <windows.h>
#include <taskschd.h>
#include <stdio.h>
#include <wchar.h>

#define CHECK(op) do { step = #op; hr = (op); if (FAILED(hr)) goto done; } while (0)
#define REQUIRE(ok, msg) do { if (!(ok)) { step = msg; hr = E_FAIL; goto done; } } while (0)

int wmain(int argc, wchar_t **argv) {
    if (argc != 2) return 2;
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (FAILED(hr)) {
        printf("CoInitializeEx 0x%08lX", (unsigned long)hr);
        return 1;
    }
    ITaskService *service = NULL;
    ITaskFolder *folder = NULL;
    IRegisteredTask *task = NULL;
    ITaskDefinition *def = NULL;
    ITaskSettings *settings = NULL;
    IActionCollection *actions = NULL;
    IAction *action = NULL;
    IExecAction *exec = NULL;
    VARIANT empty;
    VariantInit(&empty);
    VARIANT_BOOL enabled = VARIANT_FALSE, allowed = VARIANT_FALSE;
    LONG count = 0;
    BSTR root = SysAllocString(L"\\"), name = SysAllocString(L"ClassPower-Update");
    BSTR path = NULL, args = NULL;
    const char *step;
    REQUIRE(root && name, "allocation failed");
    CHECK(CoCreateInstance(&CLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER,
                           &IID_ITaskService, (void **)&service));
    CHECK(ITaskService_Connect(service, empty, empty, empty, empty));
    CHECK(ITaskService_GetFolder(service, root, &folder));
    CHECK(ITaskFolder_GetTask(folder, name, &task));
    CHECK(IRegisteredTask_get_Enabled(task, &enabled));
    REQUIRE(enabled, "task disabled");
    CHECK(IRegisteredTask_get_Definition(task, &def));
    CHECK(ITaskDefinition_get_Settings(def, &settings));
    CHECK(ITaskSettings_get_AllowDemandStart(settings, &allowed));
    REQUIRE(allowed, "on-demand start disabled");
    CHECK(ITaskDefinition_get_Actions(def, &actions));
    CHECK(IActionCollection_get_Count(actions, &count));
    REQUIRE(count == 1, "unexpected action count");
    CHECK(IActionCollection_get_Item(actions, 1, &action));
    CHECK(IAction_QueryInterface(action, &IID_IExecAction, (void **)&exec));
    CHECK(IExecAction_get_Path(exec, &path));
    CHECK(IExecAction_get_Arguments(exec, &args));
    REQUIRE(path && (!_wcsicmp(path, L"%ProgramFiles%\\ClassPower\\ClassPowerUpdate.exe")
                     || !_wcsicmp(path, argv[1])), "unexpected update path");
    REQUIRE(args && !_wcsicmp(args, L"/S"), "unexpected arguments");
done:
    if (FAILED(hr)) printf("%s 0x%08lX", step, (unsigned long)hr);
    else printf("ClassPower-Update: enabled, demand start allowed, action verified");
    SysFreeString(args);
    SysFreeString(path);
    SysFreeString(name);
    SysFreeString(root);
    if (exec) IExecAction_Release(exec);
    if (action) IAction_Release(action);
    if (actions) IActionCollection_Release(actions);
    if (settings) ITaskSettings_Release(settings);
    if (def) ITaskDefinition_Release(def);
    if (task) IRegisteredTask_Release(task);
    if (folder) ITaskFolder_Release(folder);
    if (service) ITaskService_Release(service);
    CoUninitialize();
    return FAILED(hr) ? 1 : 0;
}
