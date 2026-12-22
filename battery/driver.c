/* SPDX-License-Identifier: MIT */
/*
 * battery.sys: the internal battery (SILICONNT\SMC_BATTERY, a child device of the SMC
 * driver) as a miniport of Windows's battery class driver, battc.sys. After Microsoft's
 * simbatt sample (Windows-driver-samples, simbatt/func/wdf.c).
 *
 * battc.sys is a library the driver links to, not a device: it registers the battery's
 * device interface on this device, and gets every device control and system control request
 * before KMDF does. It asks its questions through the callbacks in query.c, at
 * PASSIVE_LEVEL.
 *
 * In D0, an event of the SMC about the battery or the power makes Windows ask for the status
 * again and the charger be judged again; so does a timer, because the SMC does not send an
 * event for every change of the charge.
 */

#include "battery.h"

#define REFRESH_MS 60000u

DRIVER_INITIALIZE DriverEntry;
static EVT_WDF_DRIVER_UNLOAD bat_unload;
static EVT_WDF_DRIVER_DEVICE_ADD bat_device_add;
static EVT_WDF_DEVICE_SELF_MANAGED_IO_INIT bat_io_init;
static EVT_WDF_DEVICE_SELF_MANAGED_IO_SUSPEND bat_io_suspend;
static EVT_WDF_DEVICE_SELF_MANAGED_IO_RESTART bat_io_restart;
static EVT_WDF_DEVICE_SELF_MANAGED_IO_CLEANUP bat_io_cleanup;
static EVT_WDF_TIMER bat_timer;
static EVT_WDF_WORKITEM bat_charger_work;
static EVT_WDFDEVICE_WDM_IRP_PREPROCESS bat_device_control;
static EVT_WDFDEVICE_WDM_IRP_PREPROCESS bat_system_control;
static BCLASS_QUERY_TAG_CALLBACK bat_query_tag;
static BCLASS_SET_INFORMATION_CALLBACK bat_set_information;
static BCLASS_SET_STATUS_NOTIFY_CALLBACK bat_set_status_notify;
static BCLASS_DISABLE_STATUS_NOTIFY_CALLBACK bat_disable_status_notify;
static WMI_QUERY_REGINFO_CALLBACK bat_wmi_reginfo;
static WMI_QUERY_DATABLOCK_CALLBACK bat_wmi_query;

static UNICODE_STRING g_registry_path; /* WMI wants it */

/* --------------------------------------------------------------------------------- */
/* What battc.sys asks that needs no key                                              */

_Use_decl_annotations_
static NTSTATUS bat_query_tag(PVOID context, PULONG tag)
{
    *tag = ((PBAT_DEVICE)context)->tag;
    return STATUS_SUCCESS;
}

_Use_decl_annotations_
static NTSTATUS bat_set_information(PVOID context, ULONG tag, BATTERY_SET_INFORMATION_LEVEL level,
                                    PVOID buffer)
{
    UNREFERENCED_PARAMETER(context);
    UNREFERENCED_PARAMETER(tag);
    UNREFERENCED_PARAMETER(level);
    UNREFERENCED_PARAMETER(buffer);
    return STATUS_NOT_SUPPORTED;
}

/* The SMC has no key for a capacity to give notice at; battc.sys then asks more often. */
_Use_decl_annotations_
static NTSTATUS bat_set_status_notify(PVOID context, ULONG tag, PBATTERY_NOTIFY notify)
{
    UNREFERENCED_PARAMETER(context);
    UNREFERENCED_PARAMETER(tag);
    UNREFERENCED_PARAMETER(notify);
    return STATUS_NOT_SUPPORTED;
}

_Use_decl_annotations_
static NTSTATUS bat_disable_status_notify(PVOID context)
{
    UNREFERENCED_PARAMETER(context);
    return STATUS_NOT_SUPPORTED;
}

/* --------------------------------------------------------------------------------- */
/* WMI: only battc.sys's own data blocks                                              */

_Use_decl_annotations_
static NTSTATUS bat_wmi_reginfo(PDEVICE_OBJECT device, PULONG flags, PUNICODE_STRING instance,
                                PUNICODE_STRING *registry_path, PUNICODE_STRING mof,
                                PDEVICE_OBJECT *pdo)
{
    UNREFERENCED_PARAMETER(instance);
    UNREFERENCED_PARAMETER(mof);
    *flags = WMIREG_FLAG_INSTANCE_PDO;
    *registry_path = &g_registry_path;
    *pdo = WdfDeviceWdmGetPhysicalDevice(WdfWdmDeviceGetWdfDeviceHandle(device));
    return STATUS_SUCCESS;
}

_Use_decl_annotations_
static NTSTATUS bat_wmi_query(PDEVICE_OBJECT device, PIRP irp, ULONG guid, ULONG instance,
                              ULONG instances, PULONG lengths, ULONG size, PUCHAR buffer)
{
    PBAT_DEVICE d = bat_get(WdfWdmDeviceGetWdfDeviceHandle(device));
    NTSTATUS status;

    UNREFERENCED_PARAMETER(instance);
    UNREFERENCED_PARAMETER(instances);
    status = BatteryClassQueryWmiDataBlock(d->class_handle, device, irp, guid, lengths, size,
                                           buffer);
    if (status == STATUS_WMI_GUID_NOT_FOUND)
        status = WmiCompleteRequest(device, irp, status, 0, IO_NO_INCREMENT);
    return status;
}

/* --------------------------------------------------------------------------------- */
/* Requests: battc.sys first, KMDF gets what battc.sys does not take. PASSIVE_LEVEL    */

static NTSTATUS bat_device_control(WDFDEVICE device, PIRP irp)
{
    PBAT_DEVICE d = bat_get(device);
    NTSTATUS status = STATUS_NOT_SUPPORTED;

    WdfWaitLockAcquire(d->class_lock, NULL);
    if (d->class_handle)
        status = BatteryClassIoctl(d->class_handle, irp);
    WdfWaitLockRelease(d->class_lock);
    if (status != STATUS_NOT_SUPPORTED)
        return status;
    IoSkipCurrentIrpStackLocation(irp);
    return WdfDeviceWdmDispatchPreprocessedIrp(device, irp);
}

static NTSTATUS bat_system_control(WDFDEVICE device, PIRP irp)
{
    PBAT_DEVICE d = bat_get(device);
    SYSCTL_IRP_DISPOSITION disposition = IrpForward;
    NTSTATUS status = STATUS_NOT_SUPPORTED;

    WdfWaitLockAcquire(d->class_lock, NULL);
    if (d->class_handle)
        status = BatteryClassSystemControl(d->class_handle, &d->wmi,
                                           WdfDeviceWdmGetDeviceObject(device), irp, &disposition);
    WdfWaitLockRelease(d->class_lock);
    if (disposition == IrpProcessed)
        return status;
    if (disposition == IrpNotCompleted) {
        IoCompleteRequest(irp, IO_NO_INCREMENT);
        return status;
    }
    IoSkipCurrentIrpStackLocation(irp);
    return WdfDeviceWdmDispatchPreprocessedIrp(device, irp);
}

/* --------------------------------------------------------------------------------- */
/* Changes: only between watch() and bat_io_suspend(), while class_handle stays          */

/* Up to DISPATCH_LEVEL. */
static void refresh(PBAT_DEVICE d)
{
    BatteryClassStatusNotify(d->class_handle);
    WdfWorkItemEnqueue(d->charger_work);
}

/* The SMC driver calls it at DISPATCH_LEVEL, under a spin lock. */
static void bat_smc_event(PVOID context, ULONG number)
{
    if (!bat_event(number))
        return;
    bat_log_add(BAT_LC_EVENTS, 1);
    refresh(context);
}

static VOID bat_timer(WDFTIMER timer)
{
    refresh(bat_get(WdfTimerGetParentObject(timer)));
}

static VOID bat_charger_work(WDFWORKITEM work)
{
    bat_check_charger(bat_get(WdfWorkItemGetParentObject(work)));
}

static void watch(PBAT_DEVICE d)
{
    d->events.add_listener(d->events.header.Context, &d->listener);
    WdfTimerStart(d->timer, WDF_REL_TIMEOUT_IN_MS(REFRESH_MS));
    refresh(d); /* the SMC does not tell what happened before */
}

/* --------------------------------------------------------------------------------- */
/* The device                                                                         */

/* The battery comes to Windows once the device is in D0 for the first time. */
static NTSTATUS bat_io_init(WDFDEVICE device)
{
    PBAT_DEVICE d = bat_get(device);
    BATTERY_MINIPORT_INFO_V1_1 info = {
        .MajorVersion = BATTERY_CLASS_MAJOR_VERSION,
        .MinorVersion = BATTERY_CLASS_MINOR_VERSION_1,
        .Context = d,
        .QueryTag = bat_query_tag,
        .QueryInformation = bat_query_information,
        .SetInformation = bat_set_information,
        .QueryStatus = bat_query_status,
        .SetStatusNotify = bat_set_status_notify,
        .DisableStatusNotify = bat_disable_status_notify,
        .Pdo = WdfDeviceWdmGetPhysicalDevice(device),
        .Fdo = WdfDeviceWdmGetDeviceObject(device),
    };
    NTSTATUS status;

    status = smc_client_open(device, &d->smc);
    if (!NT_SUCCESS(status)) {
        bat_log("opening the SMC: %08x", status);
        bat_log_keep();
        return status;
    }
    status = WdfIoTargetQueryForInterface(d->smc, &GUID_SILICONNT_SMC_EVENTS,
                                          (PINTERFACE)&d->events, sizeof(d->events),
                                          SILICONNT_SMC_EVENTS_VERSION, NULL);
    if (!NT_SUCCESS(status)) {
        bat_log("the SMC's events: %08x", status);
        bat_log_keep();
        return status;
    }
    WdfWaitLockAcquire(d->class_lock, NULL);
    status = BatteryClassInitializeDevice((PBATTERY_MINIPORT_INFO)&info, &d->class_handle);
    WdfWaitLockRelease(d->class_lock);
    if (!NT_SUCCESS(status)) {
        bat_log("BatteryClassInitializeDevice: %08x", status);
        bat_log_keep();
        return status;
    }

    /* without WMI the battery works all the same */
    status = IoWMIRegistrationControl(info.Fdo, WMIREG_ACTION_REGISTER);
    if (!NT_SUCCESS(status))
        bat_log("registering with WMI: %08x", status);
    watch(d);
    return STATUS_SUCCESS;
}

/* The device leaves D0, or goes away; the SMC is still up. */
static NTSTATUS bat_io_suspend(WDFDEVICE device)
{
    PBAT_DEVICE d = bat_get(device);

    d->events.remove_listener(d->events.header.Context, &d->listener);
    WdfTimerStop(d->timer, TRUE);
    WdfWorkItemFlush(d->charger_work);
    return STATUS_SUCCESS;
}

static NTSTATUS bat_io_restart(WDFDEVICE device)
{
    watch(bat_get(device));
    return STATUS_SUCCESS;
}

static VOID bat_io_cleanup(WDFDEVICE device)
{
    PBAT_DEVICE d = bat_get(device);

    if (!d->class_handle) /* bat_io_init() failed */
        return;
    IoWMIRegistrationControl(WdfDeviceWdmGetDeviceObject(device), WMIREG_ACTION_DEREGISTER);
    WdfWaitLockAcquire(d->class_lock, NULL);
    BatteryClassUnload(d->class_handle);
    d->class_handle = NULL;
    WdfWaitLockRelease(d->class_lock);
}

static NTSTATUS bat_device_add(WDFDRIVER driver, PWDFDEVICE_INIT init)
{
    WDF_PNPPOWER_EVENT_CALLBACKS pnp;
    WDF_TIMER_CONFIG timer;
    WDF_WORKITEM_CONFIG work;
    WDF_OBJECT_ATTRIBUTES attributes;
    WDFDEVICE device;
    PBAT_DEVICE d;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(driver);
    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&pnp);
    pnp.EvtDeviceSelfManagedIoInit = bat_io_init;
    pnp.EvtDeviceSelfManagedIoSuspend = bat_io_suspend;
    pnp.EvtDeviceSelfManagedIoRestart = bat_io_restart;
    pnp.EvtDeviceSelfManagedIoCleanup = bat_io_cleanup;
    WdfDeviceInitSetPnpPowerEventCallbacks(init, &pnp);

    status = WdfDeviceInitAssignWdmIrpPreprocessCallback(init, bat_device_control,
                                                         IRP_MJ_DEVICE_CONTROL, NULL, 0);
    if (NT_SUCCESS(status))
        status = WdfDeviceInitAssignWdmIrpPreprocessCallback(init, bat_system_control,
                                                             IRP_MJ_SYSTEM_CONTROL, NULL, 0);
    if (!NT_SUCCESS(status))
        return status;

    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attributes, BAT_DEVICE);
    status = WdfDeviceCreate(&init, &attributes, &device);
    if (!NT_SUCCESS(status))
        return status;
    d = bat_get(device);
    d->tag = 1;
    d->power_state = d->charging_state = -1; /* none yet: the first one is logged */
    d->listener.event = bat_smc_event;
    d->listener.context = d;
    d->wmi.QueryWmiRegInfo = bat_wmi_reginfo;
    d->wmi.QueryWmiDataBlock = bat_wmi_query;
    WDF_OBJECT_ATTRIBUTES_INIT(&attributes);
    attributes.ParentObject = device;
    status = WdfWaitLockCreate(&attributes, &d->class_lock);
    if (NT_SUCCESS(status))
        status = WdfWaitLockCreate(&attributes, &d->capacity_lock);
    if (NT_SUCCESS(status))
        status = WdfWaitLockCreate(&attributes, &d->charger_lock);
    if (NT_SUCCESS(status)) {
        WDF_TIMER_CONFIG_INIT_PERIODIC(&timer, bat_timer, REFRESH_MS);
        timer.AutomaticSerialization = FALSE;
        status = WdfTimerCreate(&timer, &attributes, &d->timer);
    }
    if (NT_SUCCESS(status)) {
        WDF_WORKITEM_CONFIG_INIT(&work, bat_charger_work);
        work.AutomaticSerialization = FALSE;
        status = WdfWorkItemCreate(&work, &attributes, &d->charger_work);
    }
    return status;
}

static void bat_unload(WDFDRIVER driver)
{
    UNREFERENCED_PARAMETER(driver);
    coproc_memlog_release();
}

NTSTATUS DriverEntry(PDRIVER_OBJECT driver, PUNICODE_STRING registry)
{
    static const struct coproc_memlog_desc log = BAT_LOG_DESC;
    WDF_DRIVER_CONFIG config;
    NTSTATUS status;

    if (!coproc_memlog_init(&log))
        return STATUS_INSUFFICIENT_RESOURCES;
    WDF_DRIVER_CONFIG_INIT(&config, bat_device_add);
    config.EvtDriverUnload = bat_unload;
    status = WdfDriverCreate(driver, registry, WDF_NO_OBJECT_ATTRIBUTES, &config, WDF_NO_HANDLE);
    if (!NT_SUCCESS(status)) {
        coproc_memlog_release();
        return status;
    }
    RtlInitUnicodeString(&g_registry_path, WdfDriverGetRegistryPath(WdfGetDriver()));
    return STATUS_SUCCESS;
}
