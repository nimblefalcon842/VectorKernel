#include <fltkernel.h>

#ifndef MAXUINT16
#define MAXUINT16 ((UINT16)0xffff)
#endif

extern "C"
NTSTATUS NTAPI IoCreateDriver(
	_In_opt_ PUNICODE_STRING DriverName,
	_In_ PDRIVER_INITIALIZE InitializationFunction);

#define DRIVER_PREFIX "FileDirHideDrv: "
#define DEVICE_PATH L"\\Device\\FileDirHide"
#define SYMLINK_PATH L"\\??\\FileDirHide"
#define DRIVER_TAG 'lnKV'

#define IOCTL_LIST_REGISTERED_FILEDIR CTL_CODE(0x8000, 0x0E00, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_REGISTER_FILEDIR CTL_CODE(0x8000, 0x0E01, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_REMOVE_ALL_REGISTERED_FILEDIR CTL_CODE(0x8000, 0x0E02, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_REMOVE_REGISTERED_FILEDIR CTL_CODE(0x8000, 0x0E03, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define MAXIMUM_FILE_DIRECTORY_ENTRIES 16

typedef struct _FILE_DIRECTORY_MANAGER
{
	LIST_ENTRY ListHead; // Link with HIDE_ENTRY.ListEntry
	PFLT_FILTER Filter;
	PDRIVER_OBJECT DriverObject;
	ULONG EntryCount;
	BOOLEAN IndexOccupiedStatus[MAXIMUM_FILE_DIRECTORY_ENTRIES];
	FAST_MUTEX FastMutex;
} FILE_DIRECTORY_MANAGER, * PFILE_DIRECTORY_MANAGER;

typedef struct _HIDE_ENTRY
{
	LIST_ENTRY ListEntry;
	ULONG Index;
	ULONG ParentPathLength;
	UNICODE_STRING Path;
	WCHAR PathBytes[ANY_SIZE];
} HIDE_ENTRY, * PHIDE_ENTRY;

//
// Struct for IOCTL code
//
typedef struct _LIST_FILEDIR_ENTRIES_OUTPUT
{
	ULONG Index;
	ULONG PathBytesLength;
	ULONG NextOffset;
	WCHAR Path[ANY_SIZE];
} LIST_FILEDIR_ENTRIES_OUTPUT, * PLIST_FILEDIR_ENTRIES_OUTPUT;

typedef struct _LIST_FILEDIR_ENTRIES_OUTPUT_EX
{
	ULONG Count;
	LIST_FILEDIR_ENTRIES_OUTPUT Entries[ANY_SIZE];
} LIST_FILEDIR_ENTRIES_OUTPUT_EX, * PLIST_FILEDIR_ENTRIES_OUTPUT_EX;

typedef struct _REGISTER_FILEDIR_ENTRY_INPUT
{
	ULONG PathBytesLength;
	WCHAR Path[ANY_SIZE];
} REGISTER_FILEDIR_ENTRY_INPUT, * PREGISTER_FILEDIR_ENTRY_INPUT;

typedef struct _REGISTER_FILEDIR_ENTRY_OUTPUT
{
	ULONG Index;
} REGISTER_FILEDIR_ENTRY_OUTPUT, * PREGISTER_FILEDIR_ENTRY_OUTPUT;

typedef struct _REMOVE_FILEDIR_ENTRY_INPUT
{
	ULONG Index;
} REMOVE_FILEDIR_ENTRY_INPUT, * PREMOVE_FILEDIR_ENTRY_INPUT;

//
// Process management
//
#define MAX_PROCESS_ENTRIES 32

#define IOCTL_HIDE_PROCESS          CTL_CODE(0x8000, 0x0E10, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_PROTECT_PROCESS       CTL_CODE(0x8000, 0x0E11, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_LIST_PROCESS_ENTRIES  CTL_CODE(0x8000, 0x0E12, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_REMOVE_PROCESS_ENTRY  CTL_CODE(0x8000, 0x0E13, METHOD_BUFFERED, FILE_ANY_ACCESS)
//
// Registry management
//
#define MAX_REG_ENTRIES 32
#define FDH_REG_PATH_MAX 520
#define REG_ALTITUDE L"385200"

#define IOCTL_HIDE_REGISTRY         CTL_CODE(0x8000, 0x0E20, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_REMOVE_REGISTRY_ENTRY CTL_CODE(0x8000, 0x0E21, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_LIST_REGISTRY_ENTRIES CTL_CODE(0x8000, 0x0E22, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_DUMP_REGISTRY_STATS CTL_CODE(0x8000, 0x0E23, METHOD_BUFFERED, FILE_ANY_ACCESS)

#ifndef PROCESS_TERMINATE
#define PROCESS_TERMINATE 0x0001
#endif

extern "C" POBJECT_TYPE* PsProcessType;

typedef struct _PROCESS_ENTRY
{
	ULONG Pid;
	PEPROCESS Process;
	BOOLEAN Hidden;
	BOOLEAN Protected;
} PROCESS_ENTRY, * PPROCESS_ENTRY;

typedef struct _PROCESS_ENTRY_OUTPUT
{
	ULONG Count;
	ULONG Pids[MAX_PROCESS_ENTRIES];
	UCHAR Flags[MAX_PROCESS_ENTRIES];
} PROCESS_ENTRY_OUTPUT, * PPROCESS_ENTRY_OUTPUT;

static PROCESS_ENTRY g_ProcessEntries[MAX_PROCESS_ENTRIES];
static KSPIN_LOCK g_ProcessLock;
static ULONG g_ActiveProcessLinksOffset = 0;
static ULONG g_UniqueProcessIdOffset = 0;
static LIST_ENTRY* g_PsActiveProcessHead = nullptr;
static PVOID g_ObRegistration = nullptr;
static BOOLEAN g_ProcessNotifyRegistered = false;

//
// Registry management
//
typedef struct _REG_ENTRY
{
	BOOLEAN Used;
	ULONG Index;
	ULONG_PTR ObjectId;
	ULONG_PTR ParentId;
	PVOID KeyObject;
	PVOID ParentObject;
	UNICODE_STRING Name;
	UNICODE_STRING Path;
	ULONG TailCount;
	USHORT TailLen[32];
	WCHAR Tail[32][64];
	WCHAR NameBytes[256];
	WCHAR PathBytes[FDH_REG_PATH_MAX];
} REG_ENTRY, * PREG_ENTRY;

typedef struct _REGISTER_REGISTRY_ENTRY_INPUT
{
	ULONG PathBytesLength;
	WCHAR Path[ANY_SIZE];
} REGISTER_REGISTRY_ENTRY_INPUT, * PREGISTER_REGISTRY_ENTRY_INPUT;

typedef struct _REGISTRY_LIST_OUTPUT
{
	ULONG Count;
	ULONG Indexes[MAX_REG_ENTRIES];
	USHORT Lengths[MAX_REG_ENTRIES];
	WCHAR Paths[MAX_REG_ENTRIES][FDH_REG_PATH_MAX];
} REGISTRY_LIST_OUTPUT, * PREGISTRY_LIST_OUTPUT;

static REG_ENTRY g_RegEntries[MAX_REG_ENTRIES];
static KSPIN_LOCK g_RegLock;
static LARGE_INTEGER g_CmCookie = { 0 };
static volatile ULONG g_RegCount = 0;
static BOOLEAN g_RegRegistered = false;

typedef NTSTATUS(NTAPI* PCM_GET_KEY_ID_EX)(PLARGE_INTEGER, PVOID, PULONG_PTR, PCUNICODE_STRING*, ULONG);

static PCM_GET_KEY_ID_EX g_CmGetKeyId = nullptr;
static volatile LONG g_CbDepth = 0;
static volatile ULONG g_EnumHits = 0;
static volatile ULONG g_EnumIrql = 0;
static volatile ULONG g_EnumIdFail = 0;
static volatile ULONG g_EnumObjNull = 0;
static volatile ULONG g_EnumMatch = 0;
static volatile ULONG g_EnumBump = 0;
static volatile ULONG g_LastIndex = 0;

static void DbgLog(_In_ PCWSTR ValueName, _In_ ULONG_PTR Value);

static BOOLEAN ValidateLinksOffset(ULONG Offset)
{
	LIST_ENTRY* links = (LIST_ENTRY*)((PUCHAR)::PsGetCurrentProcess() + Offset);
	LIST_ENTRY* forward;
	LIST_ENTRY* backward;

	__try
	{
		forward = links->Flink;
		backward = links->Blink;

		if (forward == nullptr || backward == nullptr)
			return false;

		if (forward->Blink != links)
			return false;

		if (backward->Flink != links)
			return false;
	}
	__except (EXCEPTION_EXECUTE_HANDLER)
	{
		return false;
	}

	return true;
}

typedef struct _CID_ENTRY
{
	PVOID Object;
	ULONG_PTR Value;
} CID_ENTRY, * PCID_ENTRY;

typedef PCID_ENTRY(NTAPI* PEX_MAP_HANDLE)(PVOID, HANDLE);
typedef VOID(NTAPI* PEX_UNLOCK_ENTRY)(PVOID, PCID_ENTRY);
typedef BOOLEAN(NTAPI* PEX_DESTROY_HANDLE)(PVOID, PCID_ENTRY, PVOID);
typedef ULONG_PTR(NTAPI* PEX_CREATE_HANDLE)(PVOID, PCID_ENTRY);

extern "C" PVOID NTAPI RtlPcToFileHeader(PVOID PcValue, PVOID* BaseOfImage);

static PVOID g_PspCidTable = nullptr;
static PEX_MAP_HANDLE g_ExMapHandleToPointer = nullptr;
static PEX_UNLOCK_ENTRY g_ExUnlockHandleTableEntry = nullptr;
static PEX_DESTROY_HANDLE g_ExDestroyHandle = nullptr;
static PEX_CREATE_HANDLE g_ExCreateHandle = nullptr;

static ULONG ResolveCidRoutines()
{
	UNICODE_STRING name;
	ULONG mask = 0;

	::RtlInitUnicodeString(&name, L"ExMapHandleToPointer");
	g_ExMapHandleToPointer = (PEX_MAP_HANDLE)::MmGetSystemRoutineAddress(&name);
	if (g_ExMapHandleToPointer != nullptr)
		mask |= 1;

	::RtlInitUnicodeString(&name, L"ExUnlockHandleTableEntry");
	g_ExUnlockHandleTableEntry = (PEX_UNLOCK_ENTRY)::MmGetSystemRoutineAddress(&name);
	if (g_ExUnlockHandleTableEntry != nullptr)
		mask |= 2;

	::RtlInitUnicodeString(&name, L"ExDestroyHandle");
	g_ExDestroyHandle = (PEX_DESTROY_HANDLE)::MmGetSystemRoutineAddress(&name);
	if (g_ExDestroyHandle != nullptr)
		mask |= 4;

	::RtlInitUnicodeString(&name, L"ExCreateHandle");
	g_ExCreateHandle = (PEX_CREATE_HANDLE)::MmGetSystemRoutineAddress(&name);
	if (g_ExCreateHandle != nullptr)
		mask |= 8;

	return mask;
}

static PVOID FindPspCidTable()
{
	UNICODE_STRING routineName = RTL_CONSTANT_STRING(L"PsGetProcessId");
	PVOID routine = ::MmGetSystemRoutineAddress(&routineName);
	PVOID base = nullptr;
	PUCHAR imageBase;
	ULONG imageSize = 0x1000000;
	PEPROCESS systemProcess = nullptr;
	ULONG_PTR* slot;
	ULONG_PTR end;
	PVOID table = nullptr;

	if (routine == nullptr || g_ExMapHandleToPointer == nullptr || g_ExUnlockHandleTableEntry == nullptr)
		return nullptr;

	if (::RtlPcToFileHeader(routine, &base) == nullptr || base == nullptr)
		return nullptr;

	imageBase = (PUCHAR)base;

	__try
	{
		ULONG eLfanew = *(ULONG*)(imageBase + 0x3C);
		ULONG size = *(ULONG*)(imageBase + eLfanew + 0x50);

		if (size > 0x100000 && size < 0x4000000)
			imageSize = size;
	}
	__except (EXCEPTION_EXECUTE_HANDLER)
	{
	}

	if (!NT_SUCCESS(::PsLookupProcessByProcessId((HANDLE)4, &systemProcess)))
		return nullptr;

	slot = (ULONG_PTR*)imageBase;
	end = (ULONG_PTR)imageBase + imageSize;

	for (; (ULONG_PTR)slot < end; slot++)
	{
		PVOID candidate;
		PCID_ENTRY entry;

		__try
		{
			candidate = (PVOID)*slot;
		}
		__except (EXCEPTION_EXECUTE_HANDLER)
		{
			continue;
		}

		if (candidate == nullptr || ((ULONG_PTR)candidate & 0x7) != 0)
			continue;

		if ((ULONG_PTR)candidate < 0xFFFF800000000000ull)
			continue;

		__try
		{
			if ((*(ULONG_PTR*)candidate & 0x3) != 1)
				continue;
		}
		__except (EXCEPTION_EXECUTE_HANDLER)
		{
			continue;
		}

		entry = g_ExMapHandleToPointer(candidate, (HANDLE)4);

		if (entry == nullptr)
			continue;

		if ((PVOID)((ULONG_PTR)entry->Object & ~(ULONG_PTR)0x7) == systemProcess)
			table = candidate;

		g_ExUnlockHandleTableEntry(candidate, entry);

		if (table != nullptr)
			break;
	}

	::ObDereferenceObject(systemProcess);

	return table;
}

static BOOLEAN RemoveCidEntry(ULONG Pid)
{
	PCID_ENTRY entry;
	BOOLEAN removed;

	if (g_PspCidTable == nullptr || g_ExMapHandleToPointer == nullptr)
		return false;

	entry = g_ExMapHandleToPointer(g_PspCidTable, (HANDLE)(ULONG_PTR)Pid);

	if (entry == nullptr)
		return false;

	removed = (g_ExDestroyHandle != nullptr) ? g_ExDestroyHandle(g_PspCidTable, entry, nullptr) : FALSE;

	if (g_ExUnlockHandleTableEntry != nullptr)
		g_ExUnlockHandleTableEntry(g_PspCidTable, entry);

	return removed;
}

static VOID RestoreCidEntry(PEPROCESS Process)
{
	CID_ENTRY entry;

	if (g_PspCidTable == nullptr || Process == nullptr || g_ExCreateHandle == nullptr)
		return;

	::RtlZeroMemory(&entry, sizeof(entry));
	entry.Object = Process;
	entry.Value = 0x1FFFFF;

	g_ExCreateHandle(g_PspCidTable, &entry);
}

static BOOLEAN ResolveProcessOffsets()
{
	PEPROCESS self = ::PsGetCurrentProcess();
	ULONG_PTR selfPid = (ULONG_PTR)::PsGetProcessId(self);
	ULONG64* q = (ULONG64*)self;
	ULONG i, guard;
	LIST_ENTRY* links;

	DbgLog(L"p1_scan", 0);

	for (i = 0; i < 0x800 / sizeof(ULONG64); i++)
	{
		if (q[i] == (ULONG64)selfPid)
			break;
	}

	if (i >= 0x800 / sizeof(ULONG64))
		return false;

	g_UniqueProcessIdOffset = i * sizeof(ULONG64);

	DbgLog(L"o_pid", g_UniqueProcessIdOffset);

	if (ValidateLinksOffset(g_UniqueProcessIdOffset + sizeof(ULONG64)))
	{
		g_ActiveProcessLinksOffset = g_UniqueProcessIdOffset + sizeof(ULONG64);
	}
	else if (ValidateLinksOffset(g_UniqueProcessIdOffset - sizeof(ULONG64)))
	{
		g_ActiveProcessLinksOffset = g_UniqueProcessIdOffset - sizeof(ULONG64);
	}
	else
	{
		return false;
	}

	DbgLog(L"o_links", g_ActiveProcessLinksOffset);

	links = (LIST_ENTRY*)((PUCHAR)self + g_ActiveProcessLinksOffset);

	DbgLog(L"p2_walk", 0);
	guard = 0;

	while (links->Blink != links && guard++ < 0x1000)
	{
		PEPROCESS previous = (PEPROCESS)((PUCHAR)links->Blink - g_ActiveProcessLinksOffset);

		if ((ULONG_PTR)::PsGetProcessId(previous) == 4)
		{
			g_PsActiveProcessHead = links->Blink;
			DbgLog(L"p3_head", 1);
			return true;
		}

		links = links->Blink;
	}

	return false;
}

static VOID UnlinkProcessEntry(PPROCESS_ENTRY Entry)
{
	LIST_ENTRY* links = (LIST_ENTRY*)((PUCHAR)Entry->Process + g_ActiveProcessLinksOffset);
	LIST_ENTRY* forward;
	LIST_ENTRY* backward;

	__try
	{
		forward = links->Flink;
		backward = links->Blink;

		if (forward == links || backward == links)
			return;

		// both neighbours must still agree we are in the list, otherwise the
		// kernel is mid-removal and we would write stale pointers
		if (forward->Blink != links || backward->Flink != links)
			return;

		forward->Blink = backward;
		backward->Flink = forward;

		// self loop: a later RemoveEntryList from the exit path becomes a no-op
		links->Flink = links;
		links->Blink = links;

		Entry->Hidden = true;
	}
	__except (EXCEPTION_EXECUTE_HANDLER)
	{
	}
}

static VOID RelinkProcessEntry(PPROCESS_ENTRY Entry)
{
	LIST_ENTRY* links = (LIST_ENTRY*)((PUCHAR)Entry->Process + g_ActiveProcessLinksOffset);
	LIST_ENTRY* head = g_PsActiveProcessHead;
	LIST_ENTRY* first;

	Entry->Hidden = false;

	if (head == nullptr)
		return;

	__try
	{
		// only if still detached
		if (links->Flink != links)
			return;

		// reinsert at the head instead of at the saved neighbours, which may
		// have exited while the process was hidden
		first = head->Flink;
		links->Flink = first;
		links->Blink = head;
		first->Blink = links;
		head->Flink = links;
	}
	__except (EXCEPTION_EXECUTE_HANDLER)
	{
	}
}

static VOID NTAPI ProcessNotifyRoutine(HANDLE ParentId, HANDLE ProcessId, BOOLEAN Create)
{
	KIRQL irql;
	ULONG i, pid = (ULONG)(ULONG_PTR)ProcessId;
	PEPROCESS process = nullptr;
	BOOLEAN bHidden = false;

	UNREFERENCED_PARAMETER(ParentId);

	if (Create)
		return;

	KeAcquireSpinLock(&g_ProcessLock, &irql);

	for (i = 0; i < MAX_PROCESS_ENTRIES; i++)
	{
		if (g_ProcessEntries[i].Pid == pid && g_ProcessEntries[i].Process != nullptr)
		{
			process = g_ProcessEntries[i].Process;

			if (g_ProcessEntries[i].Hidden)
			{
				// kernel has already unlinked the dying process; only the record goes
				bHidden = true;
			}

			g_ProcessEntries[i].Pid = 0;
			g_ProcessEntries[i].Process = nullptr;
			g_ProcessEntries[i].Hidden = false;
			g_ProcessEntries[i].Protected = false;
			break;
		}
	}

	KeReleaseSpinLock(&g_ProcessLock, irql);

	if (bHidden)
		RestoreCidEntry(process);

	if (process)
		::ObDereferenceObject(process);
}

static PPROCESS_ENTRY FindOrCreateProcessEntry(ULONG Pid)
{
	ULONG i, freeSlot = MAX_PROCESS_ENTRIES;

	for (i = 0; i < MAX_PROCESS_ENTRIES; i++)
	{
		if (g_ProcessEntries[i].Pid == Pid)
			return &g_ProcessEntries[i];

		if (g_ProcessEntries[i].Pid == 0 && freeSlot == MAX_PROCESS_ENTRIES)
			freeSlot = i;
	}

	if (freeSlot == MAX_PROCESS_ENTRIES)
		return nullptr;

	return &g_ProcessEntries[freeSlot];
}

static NTSTATUS SetProcessState(ULONG Pid, BOOLEAN Hide)
{
	KIRQL irql;
	NTSTATUS ntstatus;
	PEPROCESS process = nullptr;
	PPROCESS_ENTRY entry;
	BOOLEAN bUnlinked = false;

	ntstatus = ::PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)Pid, &process);

	if (!NT_SUCCESS(ntstatus))
		return ntstatus;

	KeAcquireSpinLock(&g_ProcessLock, &irql);
	entry = FindOrCreateProcessEntry(Pid);

	if (entry == nullptr)
	{
		KeReleaseSpinLock(&g_ProcessLock, irql);
		::ObDereferenceObject(process);
		return STATUS_INSUFFICIENT_RESOURCES;
	}

	if (entry->Pid == 0)
	{
		entry->Pid = Pid;
		entry->Process = process;
	}
	else
	{
		::ObDereferenceObject(process);
	}

	entry->Protected = true;

	if (Hide && !entry->Hidden)
	{
		UnlinkProcessEntry(entry);
		bUnlinked = true;
	}

	KeReleaseSpinLock(&g_ProcessLock, irql);

	if (bUnlinked)
		RemoveCidEntry(Pid);

	return STATUS_SUCCESS;
}

static NTSTATUS RemoveProcessEntry(ULONG Index)
{
	KIRQL irql;
	PEPROCESS process;
	BOOLEAN bHidden = false;

	if (Index >= MAX_PROCESS_ENTRIES)
		return STATUS_INVALID_PARAMETER;

	KeAcquireSpinLock(&g_ProcessLock, &irql);

	if (g_ProcessEntries[Index].Pid == 0)
	{
		KeReleaseSpinLock(&g_ProcessLock, irql);
		return STATUS_NOT_FOUND;
	}

	process = g_ProcessEntries[Index].Process;

	if (g_ProcessEntries[Index].Hidden)
	{
		RelinkProcessEntry(&g_ProcessEntries[Index]);
		bHidden = true;
	}

	g_ProcessEntries[Index].Pid = 0;
	g_ProcessEntries[Index].Process = nullptr;
	g_ProcessEntries[Index].Hidden = false;
	g_ProcessEntries[Index].Protected = false;

	KeReleaseSpinLock(&g_ProcessLock, irql);

	if (bHidden)
		RestoreCidEntry(process);

	if (process)
		::ObDereferenceObject(process);

	return STATUS_SUCCESS;
}

static OB_PREOP_CALLBACK_STATUS ProtectPreOperation(PVOID Context, POB_PRE_OPERATION_INFORMATION Info)
{
	KIRQL irql;
	ULONG i, pid;
	BOOLEAN protect = false;

	UNREFERENCED_PARAMETER(Context);

	__try
	{
		if (Info->KernelHandle || Info->ObjectType != *PsProcessType)
			return OB_PREOP_SUCCESS;

		pid = (ULONG)(ULONG_PTR)::PsGetProcessId((PEPROCESS)Info->Object);

		KeAcquireSpinLock(&g_ProcessLock, &irql);

		for (i = 0; i < MAX_PROCESS_ENTRIES; i++)
		{
			if (g_ProcessEntries[i].Pid == pid && g_ProcessEntries[i].Protected)
			{
				protect = true;
				break;
			}
		}

		KeReleaseSpinLock(&g_ProcessLock, irql);

		if (!protect)
			return OB_PREOP_SUCCESS;

		if (Info->Operation == OB_OPERATION_HANDLE_CREATE)
			Info->Parameters->CreateHandleInformation.DesiredAccess &= ~PROCESS_TERMINATE;
		else
			Info->Parameters->DuplicateHandleInformation.DesiredAccess &= ~PROCESS_TERMINATE;
	}
	__except (EXCEPTION_EXECUTE_HANDLER)
	{
	}

	return OB_PREOP_SUCCESS;
}

static NTSTATUS InitProcessState()
{
	NTSTATUS ntstatus;
	OB_OPERATION_REGISTRATION operations[1];
	OB_CALLBACK_REGISTRATION registration;
	UNICODE_STRING altitude = RTL_CONSTANT_STRING(L"321000");
	ULONG cidMask;

	g_ActiveProcessLinksOffset = 0;
	g_UniqueProcessIdOffset = 0;
	g_PsActiveProcessHead = nullptr;
	g_PspCidTable = nullptr;

	DbgLog(L"p0_enter", 0);

	cidMask = ResolveCidRoutines();
	DbgLog(L"p6_fn", cidMask);

	if (cidMask == 0xF)
		g_PspCidTable = FindPspCidTable();

	DbgLog(L"p6_cid", (ULONG_PTR)g_PspCidTable);

	KeInitializeSpinLock(&g_ProcessLock);
	::RtlZeroMemory(g_ProcessEntries, sizeof(g_ProcessEntries));

	if (!ResolveProcessOffsets())
		return STATUS_UNSUCCESSFUL;

	ntstatus = ::PsSetCreateProcessNotifyRoutine(ProcessNotifyRoutine, FALSE);

	if (!NT_SUCCESS(ntstatus))
		return ntstatus;

	DbgLog(L"p4_notify", ntstatus);
	g_ProcessNotifyRegistered = true;

	::RtlZeroMemory(operations, sizeof(operations));
	operations[0].ObjectType = PsProcessType;
	operations[0].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
	operations[0].PreOperation = ProtectPreOperation;

	::RtlZeroMemory(&registration, sizeof(registration));
	registration.Version = OB_FLT_REGISTRATION_VERSION;
	registration.OperationRegistrationCount = 1;
	registration.OperationRegistration = operations;

	ntstatus = ::ObRegisterCallbacks(&registration, &g_ObRegistration);
	DbgLog(L"p5_ob", ntstatus);

	if (!NT_SUCCESS(ntstatus))
	{
		DbgLog(L"p5_ob_failed", 1);
		g_ObRegistration = nullptr;
	}

	return STATUS_SUCCESS;
}

static VOID TeardownProcessState()
{
	KIRQL irql;
	ULONG i, count = 0;
	PEPROCESS toRestore[MAX_PROCESS_ENTRIES];

	if (g_ObRegistration)
	{
		::ObUnRegisterCallbacks(g_ObRegistration);
		g_ObRegistration = nullptr;
	}

	if (g_ProcessNotifyRegistered)
	{
		::PsSetCreateProcessNotifyRoutine(ProcessNotifyRoutine, TRUE);
		g_ProcessNotifyRegistered = false;
	}

	KeAcquireSpinLock(&g_ProcessLock, &irql);

	for (i = 0; i < MAX_PROCESS_ENTRIES; i++)
	{
		PEPROCESS process = g_ProcessEntries[i].Process;

		if (g_ProcessEntries[i].Pid != 0 && g_ProcessEntries[i].Hidden)
		{
			RelinkProcessEntry(&g_ProcessEntries[i]);

			if (process != nullptr)
			{
				toRestore[count++] = process;
				process = nullptr;
			}
		}

		g_ProcessEntries[i].Pid = 0;
		g_ProcessEntries[i].Process = nullptr;
		g_ProcessEntries[i].Hidden = false;
		g_ProcessEntries[i].Protected = false;

		if (process != nullptr)
			::ObDereferenceObject(process);
	}

	KeReleaseSpinLock(&g_ProcessLock, irql);

	for (i = 0; i < count; i++)
	{
		RestoreCidEntry(toRestore[i]);
		::ObDereferenceObject(toRestore[i]);
	}

	g_PspCidTable = nullptr;
}

static NTSTATUS HandleProcessIoctl(ULONG Code, PIRP Irp)
{
	PIO_STACK_LOCATION stack = ::IoGetCurrentIrpStackLocation(Irp);
	PVOID buffer = Irp->AssociatedIrp.SystemBuffer;
	ULONG inLength = stack->Parameters.DeviceIoControl.InputBufferLength;
	ULONG outLength = stack->Parameters.DeviceIoControl.OutputBufferLength;
	KIRQL irql;
	ULONG i, count;
	PPROCESS_ENTRY_OUTPUT output;

	if (Code == IOCTL_LIST_PROCESS_ENTRIES)
	{
		if (buffer == nullptr || outLength < sizeof(PROCESS_ENTRY_OUTPUT))
			return STATUS_BUFFER_TOO_SMALL;

		output = (PPROCESS_ENTRY_OUTPUT)buffer;
		::RtlZeroMemory(output, sizeof(PROCESS_ENTRY_OUTPUT));

		KeAcquireSpinLock(&g_ProcessLock, &irql);
		count = 0;

		for (i = 0; i < MAX_PROCESS_ENTRIES; i++)
		{
			if (g_ProcessEntries[i].Pid == 0)
				continue;

			output->Pids[count] = g_ProcessEntries[i].Pid;
			output->Flags[count] = (UCHAR)((g_ProcessEntries[i].Hidden ? 1 : 0) | (g_ProcessEntries[i].Protected ? 2 : 0));
			count++;
		}

		::KeReleaseSpinLock(&g_ProcessLock, irql);

		output->Count = count;
		Irp->IoStatus.Information = sizeof(PROCESS_ENTRY_OUTPUT);
		return STATUS_SUCCESS;
	}

	if (inLength < sizeof(ULONG))
		return STATUS_INVALID_PARAMETER;

	switch (Code)
	{
	case IOCTL_HIDE_PROCESS:
		return SetProcessState(*(ULONG*)buffer, TRUE);

	case IOCTL_PROTECT_PROCESS:
		return SetProcessState(*(ULONG*)buffer, FALSE);

	case IOCTL_REMOVE_PROCESS_ENTRY:
		return RemoveProcessEntry(*(ULONG*)buffer);
	}

	return STATUS_INVALID_DEVICE_REQUEST;
}

//
// Prototypes
//
NTSTATUS OnCreateClose(
	_Inout_ PDEVICE_OBJECT DeviceObject,
	_Inout_ PIRP Irp
);
NTSTATUS OnDeviceControl(
	_Inout_ PDEVICE_OBJECT DeviceObject,
	_Inout_ PIRP Irp
);
NTSTATUS ListFileDirectoryEntry(
	_Out_ PVOID OutputBuffer,
	_Inout_ PULONG OutputBufferLength
);
NTSTATUS RegisterFileDirectoryEntry(
	_In_ PWCHAR Path,
	_In_ ULONG PathBytesLength,
	_Out_ PULONG RegisteredIndex
);
VOID RemoveAllFileDirectoryEntries();
NTSTATUS RemoveFileDirectoryEntry(_In_ ULONG IndexToRemove);
NTSTATUS InitMiniFilter(
	_In_ PDRIVER_OBJECT DriverObject,
	_In_ PUNICODE_STRING RegistryPath
);
NTSTATUS FilterUnload(FLT_FILTER_UNLOAD_FLAGS Flags);
FLT_POSTOP_CALLBACK_STATUS OnPostDirectoryControl(
	_Inout_ PFLT_CALLBACK_DATA Data,
	_In_ PCFLT_RELATED_OBJECTS FltObjects,
	_In_opt_ PVOID CompletionContext,
	_In_ FLT_POST_OPERATION_FLAGS Flags
);
PVOID AllocateNonPagedPool(_In_ SIZE_T PoolSize);
VOID GetFileInformationDefinitionByClass(
	_In_ FILE_INFORMATION_CLASS Class,
	_Out_ PFILE_INFORMATION_DEFINITION Information
);
ULONG GetParentDirectoryPathLength(_In_ PWCHAR BasePathName);
NTSTATUS SetMiniFilterRegistry(
	_In_ PUNICODE_STRING RegistryPath,
	_In_ PUNICODE_STRING DefaultInstanceValue,
	_In_ PUNICODE_STRING AltitudeValue
);

//
// Function Type Definition
//
typedef PVOID(NTAPI* PExAllocatePool2)(
	_In_ POOL_FLAGS Flags,
	_In_ SIZE_T NumberOfBytes,
	_In_ ULONG Tag
	);
typedef PVOID(NTAPI* PExAllocatePoolWithTag)(
	_In_ __drv_strictTypeMatch(__drv_typeExpr)POOL_TYPE PoolType,
	_In_ SIZE_T NumberOfBytes,
	_In_ ULONG Tag
	);

//
// API Address Storage
//
PExAllocatePool2 g_ExAllocatePool2 = nullptr;
PExAllocatePoolWithTag g_ExAllocatePoolWithTag = nullptr;

//
// Global Variables
//
FILE_DIRECTORY_MANAGER g_Manager = { 0 };
UNICODE_STRING g_DefaultInstance = RTL_CONSTANT_STRING(L"FileDirHide DefaultInstance");
UNICODE_STRING g_Altitude = RTL_CONSTANT_STRING(L"420000");
FLT_OPERATION_REGISTRATION const g_Callbacks[] =
{
	{ IRP_MJ_DIRECTORY_CONTROL, 0, nullptr, OnPostDirectoryControl },
	{ IRP_MJ_OPERATION_END }
};
FLT_REGISTRATION const g_FltRegister =
{
	sizeof(FLT_REGISTRATION),
	FLT_REGISTRATION_VERSION,
	0,
	nullptr,
	g_Callbacks,
	FilterUnload,
	nullptr,
	nullptr,
	nullptr,
	nullptr
};

//
// Debug logging. KdPrint has no destination unless a debugger is attached,
// so step statuses are recorded under HKLM\SOFTWARE\FDHdbg instead.
// Read them back with:  reg query HKLM\SOFTWARE\FDHdbg
//
static HANDLE g_hDbg = nullptr;
static bool g_SelfCreated = false;

static void DbgLog(_In_ PCWSTR ValueName, _In_ ULONG_PTR Value)
{
	UNICODE_STRING valueName;
	UNICODE_STRING keyName = RTL_CONSTANT_STRING(L"\\Registry\\Machine\\SOFTWARE\\FDHdbg");
	OBJECT_ATTRIBUTES keyAttributes;
	ULONG data = (ULONG)Value;

	if (g_hDbg == nullptr)
	{
		InitializeObjectAttributes(
			&keyAttributes,
			&keyName,
			OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE,
			nullptr,
			nullptr);

		if (!NT_SUCCESS(::ZwCreateKey(&g_hDbg, KEY_ALL_ACCESS, &keyAttributes, 0, nullptr, 0, nullptr)))
			return;
	}

	::RtlInitUnicodeString(&valueName, ValueName);
	::ZwSetValueKey(g_hDbg, &valueName, 0, REG_DWORD, &data, sizeof(data));
	::ZwFlushKey(g_hDbg);
}

//
// Registry hiding
//
static BOOLEAN RegPrefixMatch(PUNICODE_STRING Value, PUNICODE_STRING Prefix)
{
	ULONG i, n;

	if (Value->Length < Prefix->Length)
		return false;

	n = Prefix->Length / sizeof(WCHAR);

	for (i = 0; i < n; i++)
	{
		if (::RtlUpcaseUnicodeChar(Value->Buffer[i]) != ::RtlUpcaseUnicodeChar(Prefix->Buffer[i]))
			return false;
	}

	return true;
}

typedef struct _REG_PATH_PREFIX
{
	PCWSTR From;
	PCWSTR To;
} REG_PATH_PREFIX;

static const REG_PATH_PREFIX g_RegPathPrefixes[] =
{
	{ L"HKEY_LOCAL_MACHINE\\", L"\\Registry\\Machine\\" },
	{ L"HKLM\\", L"\\Registry\\Machine\\" },
	{ L"HKEY_USERS\\", L"\\Registry\\User\\" },
	{ L"HKU\\", L"\\Registry\\User\\" },
	{ L"\\Registry\\Machine\\", L"\\Registry\\Machine\\" },
	{ L"\\Registry\\User\\", L"\\Registry\\User\\" },
};

static NTSTATUS NormalizeRegPath(PWCHAR In, ULONG InBytes, PWCHAR Out, ULONG OutChars, PULONG OutBytes)
{
	UNICODE_STRING input, prefix;
	ULONG i, n, rest;

	if (InBytes == 0 || (InBytes % sizeof(WCHAR)) != 0)
		return STATUS_INVALID_PARAMETER;

	input.Buffer = In;
	input.Length = (USHORT)InBytes;
	input.MaximumLength = (USHORT)InBytes;

	for (i = 0; i < RTL_NUMBER_OF(g_RegPathPrefixes); i++)
	{
		::RtlInitUnicodeString(&prefix, g_RegPathPrefixes[i].From);

		if (!RegPrefixMatch(&input, &prefix))
			continue;

		n = (ULONG)::wcslen(g_RegPathPrefixes[i].To);
		rest = InBytes - prefix.Length;

		if ((n + (rest / sizeof(WCHAR))) >= OutChars)
			return STATUS_NAME_TOO_LONG;

		::memcpy(Out, g_RegPathPrefixes[i].To, n * sizeof(WCHAR));
		::memcpy(Out + n, In + (prefix.Length / sizeof(WCHAR)), rest);
		*OutBytes = (n * sizeof(WCHAR)) + rest;

		return STATUS_SUCCESS;
	}

	return STATUS_INVALID_PARAMETER;
}

//
// The callback runs at whatever IRQL the caller is at, so nothing here may
// allocate or resolve names. Entries hold referenced object pointers instead.
//
static NTSTATUS RegistryNotifyInner(ULONG_PTR Type, PVOID Argument2)
{
	NTSTATUS ntstatus = STATUS_SUCCESS;
	KIRQL irql;
	ULONG i, index = 0, lastHidden = MAX_REG_ENTRIES, k, required;
	ULONG_PTR objectId = 0;
	PVOID object = nullptr;
	PUNICODE_STRING valueName = nullptr;
	PREG_ENUMERATE_KEY_INFORMATION enumerateInfo = nullptr;
	PREG_POST_OPERATION_INFORMATION postInfo = nullptr;
	PKEY_BASIC_INFORMATION basic;

	if (g_CmGetKeyId == nullptr)
		return STATUS_SUCCESS;

	if (Type == RegNtPreEnumerateKey)
	{
		enumerateInfo = (PREG_ENUMERATE_KEY_INFORMATION)Argument2;
		object = enumerateInfo->Object;
	}
	else if (Type == RegNtPostEnumerateKey)
	{
		postInfo = (PREG_POST_OPERATION_INFORMATION)Argument2;

		if (!NT_SUCCESS(postInfo->Status) || postInfo->PreInformation == nullptr)
			return STATUS_SUCCESS;

		enumerateInfo = (PREG_ENUMERATE_KEY_INFORMATION)postInfo->PreInformation;
		object = postInfo->Object;
	}
	else if (Type == RegNtPreQueryKey)
	{
		object = ((PREG_QUERY_KEY_INFORMATION)Argument2)->Object;
	}
	else
	{
		auto pInfo = (PREG_QUERY_VALUE_KEY_INFORMATION)Argument2;
		object = pInfo->Object;
		valueName = pInfo->ValueName;
	}

	if (object == nullptr)
	{
		if (enumerateInfo != nullptr)
			g_EnumObjNull++;

		return STATUS_SUCCESS;
	}

	ntstatus = g_CmGetKeyId(&g_CmCookie, object, &objectId, nullptr, 0);

	if (!NT_SUCCESS(ntstatus))
	{
		if (enumerateInfo != nullptr)
			g_EnumIdFail++;

		return STATUS_SUCCESS;
	}

	ntstatus = STATUS_SUCCESS;

	KeAcquireSpinLock(&g_RegLock, &irql);

	if (postInfo != nullptr)
	{
		index = enumerateInfo->Index;
		g_EnumHits++;

		for (i = 0; i < MAX_REG_ENTRIES; i++)
		{
			if (!g_RegEntries[i].Used)
				continue;

			if (g_RegEntries[i].ParentId != objectId)
				continue;

			if (g_RegEntries[i].Index > index)
				continue;

			lastHidden = i;
		}

		if (lastHidden != MAX_REG_ENTRIES)
		{
			g_EnumMatch++;
			k = index - g_RegEntries[lastHidden].Index;

			if (k >= g_RegEntries[lastHidden].TailCount)
			{
				postInfo->ReturnStatus = STATUS_NO_MORE_ENTRIES;
			}
			else
			{
				required = FIELD_OFFSET(KEY_BASIC_INFORMATION, Name) + g_RegEntries[lastHidden].TailLen[k];
				basic = (PKEY_BASIC_INFORMATION)enumerateInfo->KeyInformation;

				if (basic != nullptr && enumerateInfo->Length >= required)
				{
					basic->NameLength = g_RegEntries[lastHidden].TailLen[k];
					::memcpy(basic->Name, g_RegEntries[lastHidden].Tail[k], g_RegEntries[lastHidden].TailLen[k]);

					if (enumerateInfo->ResultLength != nullptr)
						*enumerateInfo->ResultLength = required;

					postInfo->ReturnStatus = STATUS_SUCCESS;
					g_EnumBump++;
				}
			}
		}

		g_LastIndex = index;
	}
	else if (enumerateInfo != nullptr)
	{
		g_EnumHits++;
		g_LastIndex = enumerateInfo->Index;
	}
	else if (valueName != nullptr && valueName->Length != 0)
	{
		for (i = 0; i < MAX_REG_ENTRIES; i++)
		{
			if (!g_RegEntries[i].Used)
				continue;

			if (g_RegEntries[i].ObjectId == objectId)
			{
				ntstatus = STATUS_OBJECT_NAME_NOT_FOUND;
				break;
			}
		}
	}
	else
	{
		for (i = 0; i < MAX_REG_ENTRIES; i++)
		{
			if (!g_RegEntries[i].Used)
				continue;

			if (g_RegEntries[i].ObjectId == objectId)
			{
				ntstatus = STATUS_OBJECT_NAME_NOT_FOUND;
				break;
			}
		}
	}

	KeReleaseSpinLock(&g_RegLock, irql);

	return ntstatus;
}

static NTSTATUS RegistryNotify(PVOID Context, PVOID Argument1, PVOID Argument2)
{
	ULONG_PTR type = (ULONG_PTR)Argument1;
	if (type == RegNtPreEnumerateKey)
	{
		g_EnumHits++;
		g_EnumIrql = (ULONG)::KeGetCurrentIrql();
	}
	
	NTSTATUS ntstatus = STATUS_SUCCESS;

	UNREFERENCED_PARAMETER(Context);

	if (g_RegCount == 0)
		return STATUS_SUCCESS;

	if (type != RegNtPreEnumerateKey && type != RegNtPostEnumerateKey &&
		type != RegNtPreQueryKey && type != RegNtPreQueryValueKey)
		return STATUS_SUCCESS;

	if (g_CbDepth != 0)
		return STATUS_SUCCESS;

	g_CbDepth = 1;

	__try
	{
		ntstatus = RegistryNotifyInner(type, Argument2);
	}
	__except (EXCEPTION_EXECUTE_HANDLER)
	{
		ntstatus = STATUS_SUCCESS;
	}

	g_CbDepth = 0;

	return ntstatus;
}

static NTSTATUS RegisterRegistryEntry(PWCHAR Path, ULONG PathBytesLength, PULONG RegisteredIndex)
{
	NTSTATUS ntstatus;
	WCHAR full[FDH_REG_PATH_MAX];
	WCHAR* pSeparator;
	UNICODE_STRING parentKey, name, fullPath;
	OBJECT_ATTRIBUTES attributes;
	HANDLE hParent = nullptr, hKey = nullptr;
	PVOID keyObject = nullptr, parentObject = nullptr;
	ULONG_PTR keyId = 0, parentId = 0;
	PKEY_BASIC_INFORMATION basic = nullptr;
	ULONG used = 0, index = 0, slot = MAX_REG_ENTRIES, i, n, attempt, capacity = 1024, nameChars;
	KIRQL irql;
	BOOLEAN found = false;
	WCHAR tail[32][64];
	USHORT tailLen[32];
	ULONG tailCount = 0;
	LARGE_INTEGER delay;

	if (RegisteredIndex == nullptr || PathBytesLength == 0)
		return STATUS_INVALID_PARAMETER;

	if (PathBytesLength > (FDH_REG_PATH_MAX - 4) * sizeof(WCHAR))
		return STATUS_NAME_TOO_LONG;

	::RtlZeroMemory(full, sizeof(full));

	ntstatus = NormalizeRegPath(Path, PathBytesLength, full, FDH_REG_PATH_MAX - 1, &used);

	if (!NT_SUCCESS(ntstatus))
		return ntstatus;

	full[used / sizeof(WCHAR)] = L'\0';
	DbgLog(L"r0_used", used);

	if (used < 2)
		return STATUS_INVALID_PARAMETER;

	pSeparator = ::wcsrchr(full, L'\\');

	if (pSeparator == nullptr || pSeparator == full)
		return STATUS_INVALID_PARAMETER;

	parentKey.Buffer = full;
	parentKey.Length = parentKey.MaximumLength = (USHORT)((pSeparator - full) * sizeof(WCHAR));

	::RtlInitUnicodeString(&name, pSeparator + 1);

	if (name.Length == 0)
		return STATUS_INVALID_PARAMETER;

	nameChars = name.Length / sizeof(WCHAR);

	if (nameChars >= RTL_NUMBER_OF(g_RegEntries[0].NameBytes))
		return STATUS_NAME_TOO_LONG;

	fullPath.Buffer = full;
	fullPath.Length = fullPath.MaximumLength = (USHORT)used;

	InitializeObjectAttributes(&attributes, &parentKey, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, nullptr, nullptr);
	ntstatus = ::ZwOpenKey(&hParent, KEY_ENUMERATE_SUB_KEYS, &attributes);
	DbgLog(L"r1_open", ntstatus);

	if (!NT_SUCCESS(ntstatus))
		return ntstatus;

	InitializeObjectAttributes(&attributes, &fullPath, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, nullptr, nullptr);
	ntstatus = ::ZwOpenKey(&hKey, KEY_READ, &attributes);
	DbgLog(L"r2_key", ntstatus);

	if (!NT_SUCCESS(ntstatus))
	{
		::ZwClose(hParent);
		return ntstatus;
	}

	ntstatus = ::ObReferenceObjectByHandle(hParent, 0, nullptr, KernelMode, &parentObject, nullptr);
	DbgLog(L"r3_ref", ntstatus);

	if (!NT_SUCCESS(ntstatus))
	{
		::ZwClose(hKey);
		::ZwClose(hParent);
		return ntstatus;
	}

	ntstatus = ::ObReferenceObjectByHandle(hKey, 0, nullptr, KernelMode, &keyObject, nullptr);

	if (!NT_SUCCESS(ntstatus))
	{
		::ObDereferenceObject(parentObject);
		::ZwClose(hKey);
		::ZwClose(hParent);
		return ntstatus;
	}

	if (g_CmGetKeyId == nullptr)
	{
		::ObDereferenceObject(keyObject);
		::ObDereferenceObject(parentObject);
		::ZwClose(hKey);
		::ZwClose(hParent);
		return STATUS_NOT_SUPPORTED;
	}

	ntstatus = g_CmGetKeyId(&g_CmCookie, parentObject, &parentId, nullptr, 0);
	DbgLog(L"r8_pid", ntstatus);

	if (!NT_SUCCESS(ntstatus))
	{
		::ObDereferenceObject(keyObject);
		::ObDereferenceObject(parentObject);
		::ZwClose(hKey);
		::ZwClose(hParent);
		return ntstatus;
	}

	ntstatus = g_CmGetKeyId(&g_CmCookie, keyObject, &keyId, nullptr, 0);
	DbgLog(L"r9_kid", ntstatus);

	if (!NT_SUCCESS(ntstatus))
	{
		::ObDereferenceObject(keyObject);
		::ObDereferenceObject(parentObject);
		::ZwClose(hKey);
		::ZwClose(hParent);
		return ntstatus;
	}

	basic = (PKEY_BASIC_INFORMATION)AllocateNonPagedPool(capacity);

	if (basic == nullptr)
	{
		::ObDereferenceObject(keyObject);
		::ObDereferenceObject(parentObject);
		::ZwClose(hKey);
		::ZwClose(hParent);
		return STATUS_INSUFFICIENT_RESOURCES;
	}

	delay.QuadPart = -500000;

	for (attempt = 0; attempt < 6 && !found; attempt++)
	{
		if (attempt > 0)
			::KeDelayExecutionThread(KernelMode, FALSE, &delay);
		    DbgLog(L"r11_att", attempt);

		for (n = 0; n < 0x8000; n++)
		{
			ULONG resultLength = 0;

			ntstatus = ::ZwEnumerateKey(hParent, n, KeyBasicInformation, basic, capacity, &resultLength);

			if (n == 0)
				DbgLog(L"r4_enum", ntstatus);

			if (ntstatus == STATUS_BUFFER_OVERFLOW || ntstatus == STATUS_BUFFER_TOO_SMALL)
			{
				if (resultLength <= capacity)
					break;

				ExFreePoolWithTag(basic, DRIVER_TAG);
				capacity = resultLength;
				basic = (PKEY_BASIC_INFORMATION)AllocateNonPagedPool(capacity);

				if (basic == nullptr)
				{
					::ObDereferenceObject(keyObject);
					::ObDereferenceObject(parentObject);
					::ZwClose(hKey);
					::ZwClose(hParent);
					return STATUS_INSUFFICIENT_RESOURCES;
				}

				n--;
				continue;
			}

			if (!NT_SUCCESS(ntstatus))
				break;

			if (n == 0)
			{
				DbgLog(L"r5_len", basic->NameLength);
				DbgLog(L"r6_req", name.Length);
			}

			if (basic->NameLength == name.Length &&
				::_wcsnicmp(basic->Name, name.Buffer, name.Length / sizeof(WCHAR)) == 0)
			{
				index = n;
				found = true;
				break;
			}
		}

		if (found)
			break;

		if (ntstatus == STATUS_NO_MORE_ENTRIES)
			break;
	}

	DbgLog(L"r7_n", n);
	DbgLog(L"r10_end", ntstatus);

	if (found)
	{
		for (n = index + 1; n < 0x8000 && tailCount < 32; n++)
		{
			ULONG resultLength = 0;

			ntstatus = ::ZwEnumerateKey(hParent, n, KeyBasicInformation, basic, capacity, &resultLength);

			if (ntstatus == STATUS_BUFFER_OVERFLOW || ntstatus == STATUS_BUFFER_TOO_SMALL)
			{
				if (resultLength <= capacity)
					break;

				ExFreePoolWithTag(basic, DRIVER_TAG);
				capacity = resultLength;
				basic = (PKEY_BASIC_INFORMATION)AllocateNonPagedPool(capacity);

				if (basic == nullptr)
				{
					::ObDereferenceObject(keyObject);
					::ObDereferenceObject(parentObject);
					::ZwClose(hKey);
					::ZwClose(hParent);
					return STATUS_INSUFFICIENT_RESOURCES;
				}

				n--;
				continue;
			}

			if (!NT_SUCCESS(ntstatus))
				break;

			if (basic->NameLength == 0 || basic->NameLength > (64 * sizeof(WCHAR)))
				continue;

			::memcpy(tail[tailCount], basic->Name, basic->NameLength);
			tailLen[tailCount] = (USHORT)basic->NameLength;
			tailCount++;
		}
	}

	ExFreePoolWithTag(basic, DRIVER_TAG);
	::ZwClose(hKey);
	::ZwClose(hParent);

	if (!found)
	{
		::ObDereferenceObject(keyObject);
		::ObDereferenceObject(parentObject);
		return STATUS_NOT_FOUND;
	}

	KeAcquireSpinLock(&g_RegLock, &irql);

	for (i = 0; i < MAX_REG_ENTRIES; i++)
	{
		if (!g_RegEntries[i].Used)
			continue;

		if (g_RegEntries[i].Path.Length != fullPath.Length)
			continue;

		if (::RtlEqualUnicodeString(&g_RegEntries[i].Path, &fullPath, TRUE))
		{
			*RegisteredIndex = i;
			KeReleaseSpinLock(&g_RegLock, irql);
			::ObDereferenceObject(keyObject);
			::ObDereferenceObject(parentObject);
			return STATUS_SUCCESS;
		}
	}

	for (i = 0; i < MAX_REG_ENTRIES; i++)
	{
		if (!g_RegEntries[i].Used)
		{
			slot = i;
			break;
		}
	}

	if (slot == MAX_REG_ENTRIES)
	{
		KeReleaseSpinLock(&g_RegLock, irql);
		::ObDereferenceObject(keyObject);
		::ObDereferenceObject(parentObject);
		return STATUS_INSUFFICIENT_RESOURCES;
	}

	g_RegEntries[slot].Used = TRUE;
	g_RegEntries[slot].Index = index;
	g_RegEntries[slot].ObjectId = keyId;
	g_RegEntries[slot].ParentId = parentId;
	g_RegEntries[slot].KeyObject = keyObject;
	g_RegEntries[slot].ParentObject = parentObject;

	::memcpy(g_RegEntries[slot].NameBytes, name.Buffer, name.Length);
	g_RegEntries[slot].Name.Buffer = g_RegEntries[slot].NameBytes;
	g_RegEntries[slot].Name.Length = name.Length;
	g_RegEntries[slot].Name.MaximumLength = name.Length;

	::memcpy(g_RegEntries[slot].PathBytes, full, fullPath.Length);
	g_RegEntries[slot].Path.Buffer = g_RegEntries[slot].PathBytes;
	g_RegEntries[slot].Path.Length = fullPath.Length;
	g_RegEntries[slot].Path.MaximumLength = fullPath.Length;

	g_RegEntries[slot].TailCount = tailCount;

	for (i = 0; i < tailCount; i++)
	{
		::memcpy(g_RegEntries[slot].Tail[i], tail[i], tailLen[i]);
		g_RegEntries[slot].TailLen[i] = tailLen[i];
	}

	g_RegCount++;

	*RegisteredIndex = slot;

	KeReleaseSpinLock(&g_RegLock, irql);

	return STATUS_SUCCESS;
}

static NTSTATUS RemoveRegistryEntry(ULONG Index)
{
	KIRQL irql;

	if (Index >= MAX_REG_ENTRIES)
		return STATUS_INVALID_PARAMETER;

	KeAcquireSpinLock(&g_RegLock, &irql);

	if (!g_RegEntries[Index].Used)
	{
		KeReleaseSpinLock(&g_RegLock, irql);
		return STATUS_NOT_FOUND;
	}

	g_RegEntries[Index].Used = FALSE;
	g_RegEntries[Index].Index = 0;

	if (g_RegEntries[Index].KeyObject)
	{
		::ObDereferenceObject(g_RegEntries[Index].KeyObject);
		g_RegEntries[Index].KeyObject = nullptr;
	}

	if (g_RegEntries[Index].ParentObject)
	{
		::ObDereferenceObject(g_RegEntries[Index].ParentObject);
		g_RegEntries[Index].ParentObject = nullptr;
	}

	g_RegEntries[Index].Name.Length = 0;
	g_RegEntries[Index].Path.Length = 0;
	g_RegCount--;

	KeReleaseSpinLock(&g_RegLock, irql);

	return STATUS_SUCCESS;
}

static NTSTATUS HandleRegistryIoctl(ULONG Code, PIRP Irp)
{
	PIO_STACK_LOCATION stack = ::IoGetCurrentIrpStackLocation(Irp);
	PVOID buffer = Irp->AssociatedIrp.SystemBuffer;
	ULONG inLength = stack->Parameters.DeviceIoControl.InputBufferLength;
	ULONG outLength = stack->Parameters.DeviceIoControl.OutputBufferLength;
	PREGISTRY_LIST_OUTPUT output;
	KIRQL irql;
	ULONG i, count;

	if (Code == IOCTL_LIST_REGISTRY_ENTRIES)
	{
		if (buffer == nullptr || outLength < sizeof(REGISTRY_LIST_OUTPUT))
			return STATUS_BUFFER_TOO_SMALL;

		output = (PREGISTRY_LIST_OUTPUT)buffer;
		::RtlZeroMemory(output, sizeof(REGISTRY_LIST_OUTPUT));

		KeAcquireSpinLock(&g_RegLock, &irql);
		count = 0;

		for (i = 0; i < MAX_REG_ENTRIES; i++)
		{
			if (!g_RegEntries[i].Used)
				continue;

			output->Indexes[count] = i;
			output->Lengths[count] = g_RegEntries[i].Path.Length;
			::memcpy(output->Paths[count], g_RegEntries[i].Path.Buffer, g_RegEntries[i].Path.Length);
			count++;
		}

		KeReleaseSpinLock(&g_RegLock, irql);

		output->Count = count;
		Irp->IoStatus.Information = sizeof(REGISTRY_LIST_OUTPUT);
		return STATUS_SUCCESS;
	}
	if (Code == IOCTL_DUMP_REGISTRY_STATS)
	{
		PULONG stats;
		
		if (buffer == nullptr || outLength < (8 * sizeof(ULONG)))
			return STATUS_BUFFER_TOO_SMALL;

		stats = (PULONG)buffer;
		stats[0] = g_EnumHits;
		stats[1] = g_EnumIrql;
		stats[2] = g_EnumIdFail;
		stats[3] = g_EnumObjNull;
		stats[4] = g_EnumMatch;
		stats[5] = g_EnumBump;
		stats[6] = g_LastIndex;
		stats[7] = g_RegCount;
		Irp->IoStatus.Information = 8 * sizeof(ULONG);
		return STATUS_SUCCESS;

		stats = (PULONG)buffer;
		stats[0] = g_EnumHits;
		stats[1] = g_EnumMatch;
		stats[2] = g_EnumBump;
		stats[3] = g_LastIndex;
		Irp->IoStatus.Information = 4 * sizeof(ULONG);
		return STATUS_SUCCESS;
	}

	if (buffer == nullptr || inLength < sizeof(ULONG))
		return STATUS_INVALID_PARAMETER;

	if (Code == IOCTL_REMOVE_REGISTRY_ENTRY)
		return RemoveRegistryEntry(*(ULONG*)buffer);

	if (Code == IOCTL_HIDE_REGISTRY)
	{
		auto pInput = (PREGISTER_REGISTRY_ENTRY_INPUT)buffer;
		ULONG base = FIELD_OFFSET(REGISTER_REGISTRY_ENTRY_INPUT, Path);
		ULONG index = 0;
		NTSTATUS ntstatus;

		if (inLength < (base + pInput->PathBytesLength) || outLength < sizeof(ULONG))
			return STATUS_INVALID_PARAMETER;

		ntstatus = RegisterRegistryEntry((PWCHAR)&pInput->Path, pInput->PathBytesLength, &index);

		if (NT_SUCCESS(ntstatus))
			*(ULONG*)buffer = index;

		return ntstatus;
	}

	return STATUS_INVALID_DEVICE_REQUEST;
}

static NTSTATUS InitRegistryState()
{
	NTSTATUS ntstatus;
	UNICODE_STRING altitude = RTL_CONSTANT_STRING(REG_ALTITUDE);
	UNICODE_STRING routineName = RTL_CONSTANT_STRING(L"CmCallbackGetKeyObjectIDEx");

	::KeInitializeSpinLock(&g_RegLock);
	::RtlZeroMemory(g_RegEntries, sizeof(g_RegEntries));
	::RtlZeroMemory(&g_CmCookie, sizeof(g_CmCookie));
	g_RegCount = 0;
	g_EnumHits = 0;
	g_EnumHits = 0;
	g_EnumIrql = 0;
	g_EnumIdFail = 0;
	g_EnumObjNull = 0;
	g_EnumMatch = 0;
	g_EnumBump = 0;
	g_LastIndex = 0;

	g_CmGetKeyId = (PCM_GET_KEY_ID_EX)::MmGetSystemRoutineAddress(&routineName);
	DbgLog(L"p8_id", (ULONG_PTR)g_CmGetKeyId);

	if (g_CmGetKeyId == nullptr)
		return STATUS_NOT_SUPPORTED;

	__try
	{
		ntstatus = ::CmRegisterCallbackEx(
			RegistryNotify,
			&altitude,
			g_Manager.DriverObject,
			nullptr,
			&g_CmCookie,
			nullptr);
	}
	__except (EXCEPTION_EXECUTE_HANDLER)
	{
		ntstatus = GetExceptionCode();
	}

	DbgLog(L"p7_cm", ntstatus);

	if (NT_SUCCESS(ntstatus))
	{
		g_RegRegistered = true;
	}
	else
	{
		g_CmCookie.QuadPart = 0;
	}

	return ntstatus;
}

static VOID TeardownRegistryState()
{
	KIRQL irql;
	ULONG i;

	if (g_RegRegistered && g_CmCookie.QuadPart != 0)
	{
		::CmUnRegisterCallback(g_CmCookie);
		g_CmCookie.QuadPart = 0;
		g_RegRegistered = false;
	}

	KeAcquireSpinLock(&g_RegLock, &irql);

	for (i = 0; i < MAX_REG_ENTRIES; i++)
	{
		if (g_RegEntries[i].KeyObject)
			::ObDereferenceObject(g_RegEntries[i].KeyObject);

		if (g_RegEntries[i].ParentObject)
			::ObDereferenceObject(g_RegEntries[i].ParentObject);

		g_RegEntries[i].KeyObject = nullptr;
		g_RegEntries[i].ParentObject = nullptr;
		g_RegEntries[i].Used = FALSE;
	}

	g_RegCount = 0;

	KeReleaseSpinLock(&g_RegLock, irql);
}

static NTSTATUS DriverEntryReal(
	_In_ PDRIVER_OBJECT  DriverObject,
	_In_ PUNICODE_STRING RegistryPath);

//
// Driver Entry
//
// kdmapper invokes DriverEntry with DriverObject == NULL and RegistryPath == NULL.
// Everything below needs both, so build a real driver object first; IoCreateDriver
// also produces a valid RegistryPath (\Registry\...\Services\FileDirHide) matching
// the service key created by "sc create FileDirHide".
//
extern "C"
NTSTATUS DriverEntry(
	_In_ PDRIVER_OBJECT  DriverObject,
	_In_ PUNICODE_STRING RegistryPath)
{
	if (DriverObject == nullptr)
	{
		UNICODE_STRING driverName = RTL_CONSTANT_STRING(L"\\Driver\\FileDirHide");
		g_SelfCreated = true;
		return ::IoCreateDriver(&driverName, (PDRIVER_INITIALIZE)DriverEntryReal);
	}

	return DriverEntryReal(DriverObject, RegistryPath);
}

static VOID DriverUnloadReal(_In_ PDRIVER_OBJECT DriverObject)
{
	UNREFERENCED_PARAMETER(DriverObject);
	TeardownProcessState();
	TeardownRegistryState();
	FilterUnload(0);
}

static NTSTATUS DriverEntryReal(
	_In_ PDRIVER_OBJECT  DriverObject,
	_In_ PUNICODE_STRING RegistryPath)
{
	NTSTATUS ntstatus = STATUS_UNSUCCESSFUL;
	UNICODE_STRING symLink = RTL_CONSTANT_STRING(SYMLINK_PATH);
	PDEVICE_OBJECT deviceObject = nullptr;
	bool bSymLinkCreated = false;
	UNICODE_STRING ownRegistryPath = RTL_CONSTANT_STRING(L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\FileDirHide");

	if (g_SelfCreated)
		RegistryPath = &ownRegistryPath;
	if (g_SelfCreated && DriverObject->DriverExtension)
		RtlInitUnicodeString(&DriverObject->DriverExtension->ServiceKeyName, L"FileDirHide");

	KdPrint((DRIVER_PREFIX "Manager object is at 0x%p.\n", &g_Manager));
	DbgLog(L"s0_drvobj", (ULONG_PTR)DriverObject);
	DbgLog(L"s0_regpath", (ULONG_PTR)RegistryPath);
	DbgLog(L"s0_drvsection", (ULONG_PTR)DriverObject->DriverSection);

	do
	{
		UNICODE_STRING deviceName = RTL_CONSTANT_STRING(DEVICE_PATH);
		UNICODE_STRING routineName{ 0 };

		::RtlInitUnicodeString(&routineName, L"ExAllocatePool2");
		g_ExAllocatePool2 = (PExAllocatePool2)::MmGetSystemRoutineAddress(&routineName);

		if (g_ExAllocatePool2 == nullptr)
		{
			KdPrint((DRIVER_PREFIX "Failed to resolve ExAllocatePool2() API. Trying to resolve ExAllocatePoolWithTag() API.\n"));
			::RtlInitUnicodeString(&routineName, L"ExAllocatePoolWithTag");
			g_ExAllocatePoolWithTag = (PExAllocatePoolWithTag)::MmGetSystemRoutineAddress(&routineName);
		}

		if (g_ExAllocatePool2)
		{
			KdPrint((DRIVER_PREFIX "ExAllocatePool2() API is at 0x%p.\n", (PVOID)g_ExAllocatePool2));
		}
		else if (g_ExAllocatePoolWithTag)
		{
			KdPrint((DRIVER_PREFIX "ExAllocatePoolWithTag() API is at 0x%p.\n", (PVOID)g_ExAllocatePoolWithTag));
		}
		else
		{
			KdPrint((DRIVER_PREFIX "Failed to resolve ExAllocatePool2() API and ExAllocatePoolWithTag() API.\n"));
			break;
		}

		DbgLog(L"s1_pool", g_ExAllocatePool2 ? 2u : (g_ExAllocatePoolWithTag ? 3u : 0u));

		::InitializeListHead(&g_Manager.ListHead);
		::ExInitializeFastMutex(&g_Manager.FastMutex);

		__try
		{
			ntstatus = InitMiniFilter(DriverObject, RegistryPath);
		}
		__except (EXCEPTION_EXECUTE_HANDLER)
		{
			ntstatus = GetExceptionCode();
		}
		DbgLog(L"s2_initfilter", ntstatus);

		if (!NT_SUCCESS(ntstatus))
		{
			KdPrint((DRIVER_PREFIX "Failed to initialize mini-filter (NTSTATUS = 0x%08X).\n", ntstatus));
			break;
		}

		__try
		{
			ntstatus = ::IoCreateDevice(
				DriverObject,
				0,
				&deviceName,
				FILE_DEVICE_UNKNOWN,
				0,
				FALSE,
				&deviceObject);
		}
		__except (EXCEPTION_EXECUTE_HANDLER)
		{
			ntstatus = GetExceptionCode();
			deviceObject = nullptr;
		}
		DbgLog(L"s3_device", ntstatus);

		if (!NT_SUCCESS(ntstatus))
		{
			deviceObject = nullptr;
			KdPrint((DRIVER_PREFIX "Failed to create device (NTSTATUS = 0x%08X).\n", ntstatus));
			break;
		}

		__try
		{
			ntstatus = ::IoCreateSymbolicLink(&symLink, &deviceName);
		}
		__except (EXCEPTION_EXECUTE_HANDLER)
		{
			ntstatus = GetExceptionCode();
		}
		DbgLog(L"s4_symlink", ntstatus);

		if (!NT_SUCCESS(ntstatus))
		{
			KdPrint((DRIVER_PREFIX "Failed to create symbolic link (NTSTATUS = 0x%08X).\n", ntstatus));
			break;
		}

		bSymLinkCreated = true;

		__try
		{
			ntstatus = ::FltStartFiltering(g_Manager.Filter);
		}
		__except (EXCEPTION_EXECUTE_HANDLER)
		{
			ntstatus = GetExceptionCode();
		}
		DbgLog(L"s5_start", ntstatus);

		if (!NT_SUCCESS(ntstatus))
		{
			KdPrint((DRIVER_PREFIX "Failed to start filter (NTSTATUS = 0x%08X).\n", ntstatus));
			break;
		}

		DriverObject->MajorFunction[IRP_MJ_CREATE] = OnCreateClose;
		DriverObject->MajorFunction[IRP_MJ_CLOSE] = OnCreateClose;
		DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = OnDeviceControl;
		g_Manager.DriverObject = DriverObject;
        __try
		{
			ntstatus = InitProcessState();
		}
		__except (EXCEPTION_EXECUTE_HANDLER)
		{
			ntstatus = GetExceptionCode();
		}
		DbgLog(L"s6_proc", ntstatus);

		if (!NT_SUCCESS(ntstatus))
		{
			KdPrint((DRIVER_PREFIX "Failed to initialize process state (NTSTATUS = 0x%08X).\n", ntstatus));
			break;
		}
        __try
		{
			ntstatus = InitRegistryState();
		}
		__except (EXCEPTION_EXECUTE_HANDLER)
		{
			ntstatus = GetExceptionCode();
		}
		DbgLog(L"s7_reg", ntstatus);

		if (!NT_SUCCESS(ntstatus))
		{
			KdPrint((DRIVER_PREFIX "Registry callback is not registered (NTSTATUS = 0x%08X).\n", ntstatus));
			ntstatus = STATUS_SUCCESS;
		}
	} while (false);

	if (!NT_SUCCESS(ntstatus))
	{
		TeardownProcessState();
		TeardownRegistryState();
		if (g_Manager.Filter)
			::FltUnregisterFilter(g_Manager.Filter);

		if (bSymLinkCreated)
			::IoDeleteSymbolicLink(&symLink);

		if (deviceObject)
			::IoDeleteDevice(deviceObject);
	}
    if (NT_SUCCESS(ntstatus))
		DriverObject->DriverUnload = DriverUnloadReal;
	DbgLog(L"s9_exit", ntstatus);

	return ntstatus;
}

//
// Major Functions
//
NTSTATUS OnCreateClose(
	_Inout_ PDEVICE_OBJECT DeviceObject,
	_Inout_ PIRP Irp)
{
	UNREFERENCED_PARAMETER(DeviceObject);

	NTSTATUS ntstatus = STATUS_SUCCESS;
	Irp->IoStatus.Status = ntstatus;
	Irp->IoStatus.Information = 0u;
	IoCompleteRequest(Irp, IO_NO_INCREMENT);

	return ntstatus;
}


NTSTATUS OnDeviceControl(
	_Inout_ PDEVICE_OBJECT DeviceObject,
	_Inout_ PIRP Irp)
{
	UNREFERENCED_PARAMETER(DeviceObject);

	NTSTATUS ntstatus = STATUS_INVALID_DEVICE_REQUEST;
	ULONG_PTR info = NULL;
	PIO_STACK_LOCATION irpSp = ::IoGetCurrentIrpStackLocation(Irp);
	auto& dic = irpSp->Parameters.DeviceIoControl;

	switch (dic.IoControlCode)
	{
	case IOCTL_LIST_REGISTERED_FILEDIR:
	{
		PVOID pOutputBuffer = Irp->AssociatedIrp.SystemBuffer;
		ULONG nOutputBufferLength = dic.OutputBufferLength;

		if (pOutputBuffer == nullptr)
		{
			ntstatus = STATUS_INVALID_PARAMETER;
		}
		else
		{
			ntstatus = ListFileDirectoryEntry(pOutputBuffer, &nOutputBufferLength);
			info = nOutputBufferLength;
		}

		KdPrint((DRIVER_PREFIX "IOCTL_LIST_REGISTERED_FILEDIR: NTSTATUS = 0x%08X.\n", ntstatus));

		break;
	}
	case IOCTL_REGISTER_FILEDIR:
	{
		auto pRegisterInput = (PREGISTER_FILEDIR_ENTRY_INPUT)Irp->AssociatedIrp.SystemBuffer;
		ULONG nBaseInputSize = FIELD_OFFSET(REGISTER_FILEDIR_ENTRY_INPUT, Path);
		ULONG nInputBufferLength = dic.InputBufferLength;
		ULONG nOutputBufferLength = dic.OutputBufferLength;
		REGISTER_FILEDIR_ENTRY_OUTPUT registerOutput = { 0 };

		if (pRegisterInput == nullptr)
		{
			ntstatus = STATUS_INVALID_PARAMETER;
		}
		else if (nOutputBufferLength < sizeof(REGISTER_FILEDIR_ENTRY_OUTPUT))
		{
			ntstatus = STATUS_BUFFER_TOO_SMALL;
		}
		else if (nInputBufferLength < (nBaseInputSize + pRegisterInput->PathBytesLength))
		{
			ntstatus = STATUS_INVALID_PARAMETER;
		}
		else
		{
			ntstatus = RegisterFileDirectoryEntry(
				(PWCHAR)&pRegisterInput->Path,
				pRegisterInput->PathBytesLength,
				&registerOutput.Index);
			info = registerOutput.Index;
			::memcpy((PVOID)pRegisterInput, &registerOutput, sizeof(REGISTER_FILEDIR_ENTRY_OUTPUT));
		}

		KdPrint((DRIVER_PREFIX "IOCTL_REGISTER_FILEDIR: NTSTATUS = 0x%08X.\n", ntstatus));

		break;
	}
	case IOCTL_REMOVE_ALL_REGISTERED_FILEDIR:
	{
		RemoveAllFileDirectoryEntries();
		ntstatus = STATUS_SUCCESS;

		KdPrint((DRIVER_PREFIX "IOCTL_REMOVE_ALL_REGISTERED_FILEDIR: NTSTATUS = 0x%08X.\n", ntstatus));

		break;
	}
	case IOCTL_REMOVE_REGISTERED_FILEDIR:
	{
		auto pRemoveInput = (PREMOVE_FILEDIR_ENTRY_INPUT)Irp->AssociatedIrp.SystemBuffer;

		if (pRemoveInput == nullptr)
			ntstatus = STATUS_INVALID_PARAMETER;
		else
			ntstatus = RemoveFileDirectoryEntry(pRemoveInput->Index);

		KdPrint((DRIVER_PREFIX "IOCTL_REMOVE_REGISTERED_FILEDIR: NTSTATUS = 0x%08X.\n", ntstatus));

		break;
	}
	case IOCTL_HIDE_PROCESS:
	case IOCTL_PROTECT_PROCESS:
	case IOCTL_LIST_PROCESS_ENTRIES:
	case IOCTL_REMOVE_PROCESS_ENTRY:
		ntstatus = HandleProcessIoctl(dic.IoControlCode, Irp);
		if (dic.IoControlCode == IOCTL_LIST_PROCESS_ENTRIES)
			info = Irp->IoStatus.Information;
		break;
	case IOCTL_HIDE_REGISTRY:
	case IOCTL_DUMP_REGISTRY_STATS:
	case IOCTL_REMOVE_REGISTRY_ENTRY:
	case IOCTL_LIST_REGISTRY_ENTRIES:
		ntstatus = HandleRegistryIoctl(dic.IoControlCode, Irp);
		if (dic.IoControlCode == IOCTL_LIST_REGISTRY_ENTRIES || dic.IoControlCode == IOCTL_DUMP_REGISTRY_STATS)
			info = Irp->IoStatus.Information;
		break;
	}

	Irp->IoStatus.Status = ntstatus;
	Irp->IoStatus.Information = info;
	IoCompleteRequest(Irp, IO_NO_INCREMENT);

	return ntstatus;
}


//
// IOCTL functions
//
NTSTATUS ListFileDirectoryEntry(
	_Out_ PVOID OutputBuffer,
	_Inout_ PULONG OutputBufferLength)
{
	NTSTATUS ntstatus = STATUS_SUCCESS;
	ULONG nEntryOffset = FIELD_OFFSET(LIST_FILEDIR_ENTRIES_OUTPUT_EX, Entries);
	ULONG nRequiredBufferLength = nEntryOffset;

	if ((OutputBuffer == nullptr) || (OutputBufferLength == nullptr))
		return STATUS_INVALID_PARAMETER;

	if (*OutputBufferLength < nEntryOffset)
		return STATUS_BUFFER_TOO_SMALL;

	::ExAcquireFastMutex(&g_Manager.FastMutex);

	do
	{
		auto pIoctlListEntryEx = (PLIST_FILEDIR_ENTRIES_OUTPUT_EX)OutputBuffer;
		ULONG_PTR pBufferToWrite = (ULONG_PTR)OutputBuffer + nEntryOffset;
		PLIST_ENTRY pCurrentEntry = g_Manager.ListHead.Flink;
		::memset(OutputBuffer, 0, *OutputBufferLength);

		while (pCurrentEntry != &g_Manager.ListHead)
		{
			nRequiredBufferLength += FIELD_OFFSET(LIST_FILEDIR_ENTRIES_OUTPUT, Path);
			nRequiredBufferLength += ((PHIDE_ENTRY)pCurrentEntry)->Path.MaximumLength;
			pCurrentEntry = pCurrentEntry->Flink;
		}

		if (nRequiredBufferLength > *OutputBufferLength)
		{
			KdPrint((DRIVER_PREFIX "Output buffer is too small. Requrired buffer size is 0x%x bytes.\n",
				nRequiredBufferLength));
			ntstatus = STATUS_BUFFER_TOO_SMALL;
			break;
		}

		pCurrentEntry = g_Manager.ListHead.Flink;
		pIoctlListEntryEx->Count = 0;

		while (pCurrentEntry != &g_Manager.ListHead)
		{
			auto pIoctlListEntry = (PLIST_FILEDIR_ENTRIES_OUTPUT)pBufferToWrite;
			auto pEntryBuffer = (PHIDE_ENTRY)pCurrentEntry;
			ULONG nPathBufferLength = pEntryBuffer->Path.MaximumLength;
			ULONG nBlockSize = FIELD_OFFSET(LIST_FILEDIR_ENTRIES_OUTPUT, Path) + nPathBufferLength;

			pIoctlListEntry->Index = pEntryBuffer->Index;
			pIoctlListEntry->PathBytesLength = pEntryBuffer->Path.Length;
			pIoctlListEntry->NextOffset = nBlockSize;
			::memcpy(
				(PVOID)&pIoctlListEntry->Path,
				pEntryBuffer->Path.Buffer,
				pEntryBuffer->Path.Length);

			pBufferToWrite += nBlockSize;
			pIoctlListEntryEx->Count++;
			pCurrentEntry = pCurrentEntry->Flink;
		}
	} while (false);

	*OutputBufferLength = nRequiredBufferLength;
	::ExReleaseFastMutex(&g_Manager.FastMutex);

	return ntstatus;
}


NTSTATUS RegisterFileDirectoryEntry(
	_In_ PWCHAR Path,
	_In_ ULONG PathBytesLength,
	_Out_ PULONG RegisteredIndex)
{
	NTSTATUS ntstatus = STATUS_SUCCESS;
	ULONG nEntryIndex = (ULONG)-1;

	if (RegisteredIndex == nullptr)
		return STATUS_INVALID_PARAMETER;

	if (PathBytesLength > MAXUINT16)
		return STATUS_NAME_TOO_LONG;

	::ExAcquireFastMutex(&g_Manager.FastMutex);

	do
	{
		PHIDE_ENTRY pEntryBuffer = nullptr;
		// Add a NULL byte at the end of entry
		ULONG nEntrySize = FIELD_OFFSET(HIDE_ENTRY, PathBytes) + PathBytesLength + sizeof(WCHAR);
		ULONG nReminder = nEntrySize % sizeof(ULONG_PTR);

		// Adjust memory alignment
		if (nReminder != 0)
			nEntrySize += sizeof(ULONG_PTR) - nReminder;

		if (g_Manager.EntryCount > MAXIMUM_FILE_DIRECTORY_ENTRIES)
		{
			KdPrint((DRIVER_PREFIX "File/Directory list was reached to maximum.\n"));
			ntstatus = STATUS_INSUFFICIENT_RESOURCES;
			break;
		}

		for (ULONG nIndex = 0; nIndex < MAXIMUM_FILE_DIRECTORY_ENTRIES; nIndex++)
		{
			if (!g_Manager.IndexOccupiedStatus[nIndex])
			{
				nEntryIndex = nIndex;
				break;
			}
		}

		if (nEntryIndex == (ULONG)-1)
		{
			KdPrint((DRIVER_PREFIX "Failed to specify index for new entry.\n"));
			ntstatus = STATUS_NOT_FOUND;
			break;
		}

		pEntryBuffer = (PHIDE_ENTRY)AllocateNonPagedPool(nEntrySize);

		if (pEntryBuffer == nullptr)
		{
			KdPrint((DRIVER_PREFIX "Failed to allocate memory for HIDE_ENTRY.\n"));
			ntstatus = STATUS_NO_MEMORY;
			break;
		}

		// Build HIDE_ENTRY struct
		pEntryBuffer->Index = nEntryIndex;
		pEntryBuffer->Path.Length = (USHORT)PathBytesLength;
		pEntryBuffer->Path.MaximumLength = (USHORT)(nEntrySize - FIELD_OFFSET(HIDE_ENTRY, PathBytes));
		pEntryBuffer->Path.Buffer = (PWCHAR)&pEntryBuffer->PathBytes;
		::memcpy(pEntryBuffer->Path.Buffer, Path, pEntryBuffer->Path.Length);
		pEntryBuffer->ParentPathLength = GetParentDirectoryPathLength(pEntryBuffer->Path.Buffer);

		// Link HIDE_ENTRY struct
		::InsertTailList(&g_Manager.ListHead, &pEntryBuffer->ListEntry);
		g_Manager.IndexOccupiedStatus[nEntryIndex] = TRUE;
		g_Manager.EntryCount++;
		KdPrint((DRIVER_PREFIX "An entry is registered successfully (Index = %u, Path = %wZ).\n",
			nEntryIndex,
			&pEntryBuffer->Path));
	} while (false);

	*RegisteredIndex = nEntryIndex;
	::ExReleaseFastMutex(&g_Manager.FastMutex);

	return ntstatus;
}


VOID RemoveAllFileDirectoryEntries()
{
	::ExAcquireFastMutex(&g_Manager.FastMutex);

	while (g_Manager.ListHead.Flink != &g_Manager.ListHead)
	{
		auto pBufferToFree = ::RemoveHeadList(&g_Manager.ListHead);
		::ExFreePoolWithTag(pBufferToFree, DRIVER_TAG);
		g_Manager.EntryCount--;
	}

	for (auto nIndex = 0; nIndex < MAXIMUM_FILE_DIRECTORY_ENTRIES; nIndex++)
		g_Manager.IndexOccupiedStatus[nIndex] = FALSE;

	KdPrint((DRIVER_PREFIX "Removed all entries (Count = %u).\n", g_Manager.EntryCount));
	::ExReleaseFastMutex(&g_Manager.FastMutex);
}


NTSTATUS RemoveFileDirectoryEntry(_In_ ULONG IndexToRemove)
{
	NTSTATUS ntstatus = STATUS_SUCCESS;
	::ExAcquireFastMutex(&g_Manager.FastMutex);

	do
	{
		ULONG nEntryIndex = (ULONG)-1;
		PLIST_ENTRY pCurrentEntry = g_Manager.ListHead.Flink;

		while (pCurrentEntry != &g_Manager.ListHead)
		{
			ULONG nCurrentIndex = ((PHIDE_ENTRY)pCurrentEntry)->Index;

			if (nCurrentIndex == IndexToRemove)
			{
				nEntryIndex = nCurrentIndex;
				break;
			}

			pCurrentEntry = pCurrentEntry->Flink;
		}

		if (nEntryIndex == (ULONG)-1)
		{
			KdPrint((DRIVER_PREFIX "Failed to find the specified index.\n"));
			ntstatus = STATUS_NOT_FOUND;
			break;
		}

		::RemoveEntryList(pCurrentEntry);
		::ExFreePoolWithTag(pCurrentEntry, DRIVER_TAG);
		g_Manager.IndexOccupiedStatus[nEntryIndex] = FALSE;
		g_Manager.EntryCount--;
		KdPrint((DRIVER_PREFIX "An entry is removed successfully (Index = %u).\n", nEntryIndex));
	} while (false);

	::ExReleaseFastMutex(&g_Manager.FastMutex);

	return ntstatus;
}

//
// Mini-Filter Routines
//
NTSTATUS InitMiniFilter(
	_In_ PDRIVER_OBJECT DriverObject,
	_In_ PUNICODE_STRING RegistryPath)
{
	NTSTATUS ntstatus = SetMiniFilterRegistry(
		RegistryPath,
		&g_DefaultInstance,
		&g_Altitude);

	if (!NT_SUCCESS(ntstatus))
	{
		KdPrint((DRIVER_PREFIX "Failed to set registry key.\n"));
	}
	else
	{
		ntstatus = ::FltRegisterFilter(
			DriverObject,
			&g_FltRegister,
			&g_Manager.Filter);
	}

	return ntstatus;
}


NTSTATUS FilterUnload(FLT_FILTER_UNLOAD_FLAGS Flags)
{
	UNREFERENCED_PARAMETER(Flags);
	UNICODE_STRING symLink = RTL_CONSTANT_STRING(SYMLINK_PATH);

	RemoveAllFileDirectoryEntries();
	::FltUnregisterFilter(g_Manager.Filter);
	::IoDeleteSymbolicLink(&symLink);
	::IoDeleteDevice(g_Manager.DriverObject->DeviceObject);

	return STATUS_SUCCESS;
};


FLT_POSTOP_CALLBACK_STATUS OnPostDirectoryControl(
	_Inout_ PFLT_CALLBACK_DATA Data,
	_In_ PCFLT_RELATED_OBJECTS FltObjects,
	_In_opt_ PVOID CompletionContext,
	_In_ FLT_POST_OPERATION_FLAGS Flags)
{
	UNREFERENCED_PARAMETER(CompletionContext);

	if (Data->RequestorMode == KernelMode)
		return FLT_POSTOP_FINISHED_PROCESSING;

	if (Data->Iopb->MinorFunction != IRP_MN_QUERY_DIRECTORY)
		return FLT_POSTOP_FINISHED_PROCESSING;

	if (Flags & FLTFL_POST_OPERATION_DRAINING)
		return FLT_POSTOP_FINISHED_PROCESSING;

	if (Data->IoStatus.Information == 0)
		return FLT_POSTOP_FINISHED_PROCESSING;

	auto& params = Data->Iopb->Parameters.DirectoryControl.QueryDirectory;
	POBJECT_NAME_INFORMATION pDosPath = nullptr;
	NTSTATUS ntstatus = ::IoQueryFileDosDeviceName(
		FltObjects->FileObject,
		&pDosPath);

	if (!NT_SUCCESS(ntstatus))
	{
		KdPrint((DRIVER_PREFIX "Failed to resolve post processing filename.\n"));
		return FLT_POSTOP_FINISHED_PROCESSING;
	}

	KdPrint((DRIVER_PREFIX "Received a query (Path: %wZ)\n", &pDosPath->Name));

	do
	{
		FILE_INFORMATION_DEFINITION info;
		ULONG nCount = 0;
		ULONG nNextOffset = 0;
		PVOID pPreviousEntry = nullptr;
		PVOID pDataBuffer = nullptr;
		PHIDE_ENTRY pPathToHide[MAXIMUM_FILE_DIRECTORY_ENTRIES] = { nullptr };
		UNICODE_STRING rootDirectory = { 0 };
		auto pCurrentEntry = (PHIDE_ENTRY)g_Manager.ListHead.Flink;

		GetFileInformationDefinitionByClass(params.FileInformationClass, &info);

		if (info.Class == 0)
		{
			KdPrint((DRIVER_PREFIX "Invalid FileInformationClass is detected (FileInformationClass = %d).\n",
				(LONG)params.FileInformationClass));
			break;
		}

		if (params.MdlAddress)
			pDataBuffer = ::MmGetSystemAddressForMdlSafe(params.MdlAddress, NormalPagePriority);
		else
			pDataBuffer = params.DirectoryBuffer;

		if (pDataBuffer == nullptr)
			break;

		while ((PLIST_ENTRY)pCurrentEntry != &g_Manager.ListHead)
		{
			UNICODE_STRING directoryPath = { 0 };
			directoryPath.Length = (USHORT)pCurrentEntry->ParentPathLength;

			if (directoryPath.Length != (sizeof(WCHAR) * 3)) // Case for non-root directory path
				directoryPath.Length -= sizeof(WCHAR);

			directoryPath.MaximumLength = directoryPath.Length;
			directoryPath.Buffer = pCurrentEntry->Path.Buffer;

			if (::RtlEqualUnicodeString(&directoryPath, &pDosPath->Name, TRUE))
			{
				pPathToHide[nCount] = pCurrentEntry;
				nCount++;
			}

			pCurrentEntry = (PHIDE_ENTRY)pCurrentEntry->ListEntry.Flink;
		}

		if (nCount == 0)
			break;
		
		PVOID pLastKept = nullptr;
		ULONG nSkip = 0;
		ULONG nRemaining = (ULONG)Data->IoStatus.Information;

		while (nRemaining >= info.FileNameOffset)
		{
			auto filename = (PWSTR)((ULONG_PTR)pDataBuffer + info.FileNameOffset);
			auto nFileNameLength = *(ULONG*)((ULONG_PTR)pDataBuffer + info.FileNameLengthOffset);
			BOOLEAN bMatched = false;

			nNextOffset = *(ULONG*)((ULONG_PTR)pDataBuffer + info.NextEntryOffset);

			if (nNextOffset >= nRemaining)
				nNextOffset = 0;
			else
				nRemaining -= nNextOffset;

			for (ULONG nIndex = 0; nIndex < nCount; nIndex++)
			{
				if (nFileNameLength == 0)
					break;

				auto pNameToHide = (PWSTR)((ULONG_PTR)pPathToHide[nIndex]->Path.Buffer + pPathToHide[nIndex]->ParentPathLength);
				auto nHideNameLength = (ULONG)(pPathToHide[nIndex]->Path.Length - (USHORT)pPathToHide[nIndex]->ParentPathLength);

				if (nHideNameLength != nFileNameLength)
					continue;

				if (::_wcsnicmp(pNameToHide, filename, nFileNameLength / sizeof(WCHAR)) == 0)
				{
					bMatched = true;
					break;
				}
			}

			if (bMatched)
			{
				if (pLastKept == nullptr) // Still at the top of the buffer
				{
					params.DirectoryBuffer = (PVOID)((ULONG_PTR)pDataBuffer + nNextOffset);
					Data->IoStatus.Information -= nNextOffset;
					::FltSetCallbackDataDirty(Data);
				}
				else if (nNextOffset == 0) // Last entry in the buffer
				{
					*(ULONG*)((ULONG_PTR)pLastKept + info.NextEntryOffset) = 0;
				}
				else
				{
					nSkip += nNextOffset;
				}
			}
			else
			{
				if (pLastKept != nullptr && nSkip != 0)
				{
					*(ULONG*)((ULONG_PTR)pLastKept + info.NextEntryOffset) += nSkip;
					nSkip = 0;
				}

				pLastKept = pDataBuffer;
			}

			if (nNextOffset == 0)
				break;

			pDataBuffer = (PVOID)((ULONG_PTR)pDataBuffer + nNextOffset);
		}

		if (pLastKept == nullptr)
			Data->IoStatus.Information = 0;
		
	} while (false);

	ExFreePool(pDosPath);

	return FLT_POSTOP_FINISHED_PROCESSING;
}


//
// Helper functions
//
PVOID AllocateNonPagedPool(_In_ SIZE_T PoolSize)
{
	PVOID pNonPagedPool = nullptr;

	// ExAllocatePool2 API was introduced from Windows 10 2004.
	// Use ExAllocatePoolWithTag API on old OSes.
	if (g_ExAllocatePool2)
	{
		pNonPagedPool = g_ExAllocatePool2(
			POOL_FLAG_NON_PAGED,
			PoolSize,
			(ULONG)DRIVER_TAG);
	}
	else if (g_ExAllocatePoolWithTag)
	{
		pNonPagedPool = g_ExAllocatePoolWithTag(
			NonPagedPool,
			PoolSize,
			(ULONG)DRIVER_TAG);

		if (pNonPagedPool)
			::memset(pNonPagedPool, 0, PoolSize);
	}

	return pNonPagedPool;
}


// Due to SDK coding failure, FILE_INFORMATION_DEFINITION struct definition 
// varies depending on the SDK version. It would cause coding failure when 
// using macro such as FileFullDirectoryInformationDefinition, so I don't 
// use it in this code.
VOID GetFileInformationDefinitionByClass(
	_In_ FILE_INFORMATION_CLASS Class,
	_Out_ PFILE_INFORMATION_DEFINITION Information)
{
	::memset(Information, 0, sizeof(FILE_INFORMATION_DEFINITION));

	// Reference:
	// https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/flt-parameters-for-irp-mj-directory-control
	if (Class == FileFullDirectoryInformation)
	{
		Information->Class = Class;
		Information->NextEntryOffset = FIELD_OFFSET(FILE_FULL_DIR_INFORMATION, NextEntryOffset);
		Information->FileNameOffset = FIELD_OFFSET(FILE_FULL_DIR_INFORMATION, FileName);
		Information->FileNameLengthOffset = FIELD_OFFSET(FILE_FULL_DIR_INFORMATION, FileNameLength);
	}
	else if (Class == FileBothDirectoryInformation)
	{
		Information->Class = Class;
		Information->NextEntryOffset = FIELD_OFFSET(FILE_BOTH_DIR_INFORMATION, NextEntryOffset);
		Information->FileNameOffset = FIELD_OFFSET(FILE_BOTH_DIR_INFORMATION, FileName);
		Information->FileNameLengthOffset = FIELD_OFFSET(FILE_BOTH_DIR_INFORMATION, FileNameLength);
	}
	else if (Class == FileDirectoryInformation)
	{
		Information->Class = Class;
		Information->NextEntryOffset = FIELD_OFFSET(FILE_DIRECTORY_INFORMATION, NextEntryOffset);
		Information->FileNameOffset = FIELD_OFFSET(FILE_DIRECTORY_INFORMATION, FileName);
		Information->FileNameLengthOffset = FIELD_OFFSET(FILE_DIRECTORY_INFORMATION, FileNameLength);
	}
	else if (Class == FileNamesInformation)
	{
		Information->Class = Class;
		Information->NextEntryOffset = FIELD_OFFSET(FILE_NAMES_INFORMATION, NextEntryOffset);
		Information->FileNameOffset = FIELD_OFFSET(FILE_NAMES_INFORMATION, FileName);
		Information->FileNameLengthOffset = FIELD_OFFSET(FILE_NAMES_INFORMATION, FileNameLength);
	}
	else if (Class == FileIdFullDirectoryInformation)
	{
		Information->Class = Class;
		Information->NextEntryOffset = FIELD_OFFSET(FILE_ID_FULL_DIR_INFORMATION, NextEntryOffset);
		Information->FileNameOffset = FIELD_OFFSET(FILE_ID_FULL_DIR_INFORMATION, FileName);
		Information->FileNameLengthOffset = FIELD_OFFSET(FILE_ID_FULL_DIR_INFORMATION, FileNameLength);
	}
	else if (Class == FileIdBothDirectoryInformation)
	{
		Information->Class = Class;
		Information->NextEntryOffset = FIELD_OFFSET(FILE_ID_BOTH_DIR_INFORMATION, NextEntryOffset);
		Information->FileNameOffset = FIELD_OFFSET(FILE_ID_BOTH_DIR_INFORMATION, FileName);
		Information->FileNameLengthOffset = FIELD_OFFSET(FILE_ID_BOTH_DIR_INFORMATION, FileNameLength);
	}
	else if (Class == FileIdExtdDirectoryInformation)
	{
		Information->Class = Class;
		Information->NextEntryOffset = FIELD_OFFSET(FILE_ID_EXTD_DIR_INFORMATION, NextEntryOffset);
		Information->FileNameOffset = FIELD_OFFSET(FILE_ID_EXTD_DIR_INFORMATION, FileName);
		Information->FileNameLengthOffset = FIELD_OFFSET(FILE_ID_EXTD_DIR_INFORMATION, FileNameLength);
	}
	else if (Class == FileIdGlobalTxDirectoryInformation)
	{
		Information->Class = Class;
		Information->NextEntryOffset = FIELD_OFFSET(FILE_ID_GLOBAL_TX_DIR_INFORMATION, NextEntryOffset);
		Information->FileNameOffset = FIELD_OFFSET(FILE_ID_GLOBAL_TX_DIR_INFORMATION, FileName);
		Information->FileNameLengthOffset = FIELD_OFFSET(FILE_ID_GLOBAL_TX_DIR_INFORMATION, FileNameLength);
	}
}


ULONG GetParentDirectoryPathLength(_In_ PWCHAR BasePathName)
{
	auto pFinalDelimiter = ::wcsrchr(BasePathName, L'\\');

	if (pFinalDelimiter == nullptr)
		return 0u;

	return (ULONG)(pFinalDelimiter - BasePathName + 1) * sizeof(WCHAR);
}


NTSTATUS SetMiniFilterRegistry(
	_In_ PUNICODE_STRING RegistryPath,
	_In_ PUNICODE_STRING DefaultInstanceValue,
	_In_ PUNICODE_STRING AltitudeValue)
{
	HANDLE hKey = NULL;
	HANDLE hSubKey = NULL;
	NTSTATUS ntstatus = STATUS_UNSUCCESSFUL;
	WCHAR instanceName[128] = { 0 };
	WCHAR altitude[16] = { 0 };
	USHORT nInstanceLength = DefaultInstanceValue->Length;
	USHORT nAltitudeLength = AltitudeValue->Length;

	if (nInstanceLength > (USHORT)(sizeof(instanceName) - sizeof(WCHAR)))
	{
		KdPrint((DRIVER_PREFIX "DefaultInstance value for registry is too long.\n"));
		return STATUS_NAME_TOO_LONG;
	}

	if (nAltitudeLength > (USHORT)(sizeof(altitude) - sizeof(WCHAR)))
	{
		KdPrint((DRIVER_PREFIX "Altitude value for registry is too long.\n"));
		return STATUS_NAME_TOO_LONG;
	}

	::memcpy(instanceName, DefaultInstanceValue->Buffer, nInstanceLength);
	::memcpy(altitude, AltitudeValue->Buffer, nAltitudeLength);

	do
	{
		HANDLE hInstanceKey = NULL;
		UNICODE_STRING instanceKeyName = { 0 };
		UNICODE_STRING subkeyName = RTL_CONSTANT_STRING(L"Instances");
		UNICODE_STRING valueName = RTL_CONSTANT_STRING(L"DefaultInstance");
		OBJECT_ATTRIBUTES keyAttributes = RTL_CONSTANT_OBJECT_ATTRIBUTES(
			RegistryPath,
			OBJ_KERNEL_HANDLE);
		OBJECT_ATTRIBUTES subkeyAttributes = { 0 };

		ntstatus = ::ZwOpenKey(&hKey, KEY_WRITE, &keyAttributes);

		if (!NT_SUCCESS(ntstatus))
		{
			hKey = NULL;
			break;
		}

		InitializeObjectAttributes(
			&subkeyAttributes,
			&subkeyName,
			OBJ_KERNEL_HANDLE,
			hKey,
			nullptr);
		ntstatus = ::ZwCreateKey(
			&hSubKey,
			KEY_WRITE,
			&subkeyAttributes,
			0,
			nullptr,
			0,
			nullptr);

		if (!NT_SUCCESS(ntstatus))
		{
			hSubKey = NULL;
			break;
		}

		ntstatus = ::ZwSetValueKey(
			hSubKey,
			&valueName,
			0,
			REG_SZ,
			instanceName,
			nInstanceLength + sizeof(WCHAR));

		if (!NT_SUCCESS(ntstatus))
			break;

		InitializeObjectAttributes(
			&subkeyAttributes,
			DefaultInstanceValue,
			OBJ_KERNEL_HANDLE,
			hSubKey,
			nullptr);
		ntstatus = ::ZwCreateKey(
			&hInstanceKey,
			KEY_WRITE,
			&subkeyAttributes,
			0,
			nullptr,
			0,
			nullptr);

		if (!NT_SUCCESS(ntstatus))
			break;

		do
		{
			ULONG nFlags = 0;
			UNICODE_STRING altitudeName = RTL_CONSTANT_STRING(L"Altitude");
			UNICODE_STRING flagsName = RTL_CONSTANT_STRING(L"Flags");
			ntstatus = ::ZwSetValueKey(
				hInstanceKey,
				&altitudeName,
				0,
				REG_SZ,
				altitude,
				nAltitudeLength + sizeof(WCHAR));

			if (!NT_SUCCESS(ntstatus))
				break;

			ntstatus = ::ZwSetValueKey(
				hInstanceKey,
				&flagsName,
				0,
				REG_DWORD,
				&nFlags,
				sizeof(nFlags));
		} while (false);

		::ZwClose(hInstanceKey);
	} while (false);

	if (hSubKey)
	{
		if (!NT_SUCCESS(ntstatus))
			::ZwDeleteKey(hSubKey);

		::ZwClose(hSubKey);
	}

	if (hKey)
		::ZwClose(hKey);

	return ntstatus;
}
