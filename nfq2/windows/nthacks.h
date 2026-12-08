#pragma once

#include <winternl.h>

#define DIRECTORY_QUERY                 (0x0001)
#define DIRECTORY_TRAVERSE              (0x0002)
#define DIRECTORY_CREATE_OBJECT         (0x0004)
#define DIRECTORY_CREATE_SUBDIRECTORY   (0x0008)
#define DIRECTORY_ALL_ACCESS (STANDARD_RIGHTS_REQUIRED | 0xF)

#ifndef STATUS_INFO_LENGTH_MISMATCH
#define STATUS_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004L)
#endif

#define SystemProcessIdInformation ((SYSTEM_INFORMATION_CLASS)0x58)

typedef struct _SYSTEM_PROCESS_ID_INFORMATION {
	HANDLE ProcessId;
	UNICODE_STRING ImageName;
} SYSTEM_PROCESS_ID_INFORMATION, *PSYSTEM_PROCESS_ID_INFORMATION;

typedef enum _NPI_MODULEID_TYPE {
	MIT_GUID = 1,
	MIT_IF_LUID
} NPI_MODULEID_TYPE;

typedef struct _NPI_MODULEID {
	USHORT Length;
	NPI_MODULEID_TYPE Type;
	union {
		GUID Guid;
		LUID IfLuid;
	};
} NPI_MODULEID, *PNPI_MODULEID;

#define NSI_STORE_ACTIVE        1
#define NSI_TCP_ALL_TABLE       3
#define NSI_UDP_ENDPOINT_TABLE  1

struct nsi_tcp_conn_static {
	UINT unk[3];
	UINT pid;
	ULONGLONG create_time;
	ULONGLONG mod_info;
};

struct nsi_udp_endpoint_static {
	UINT pid;
	UINT unk;
	ULONGLONG create_time;
	UINT flags;
	UINT unk2;
	ULONGLONG mod_info;
};

typedef DWORD (WINAPI *PFN_NsiGetAllParameters)(
	DWORD unk,
	const NPI_MODULEID *module,
	DWORD table,
	const void *key,
	DWORD key_size,
	void *rw_data,
	DWORD rw_size,
	void *dynamic_data,
	DWORD dynamic_size,
	void *static_data,
	DWORD static_size
);

typedef struct _PROCESS_SESSION_INFORMATION {
    ULONG SessionId;
} PROCESS_SESSION_INFORMATION, *PPROCESS_SESSION_INFORMATION;

typedef struct _OBJECT_DIRECTORY_INFORMATION {
	UNICODE_STRING Name;
	UNICODE_STRING TypeName;
} OBJECT_DIRECTORY_INFORMATION, *POBJECT_DIRECTORY_INFORMATION;

#ifdef __cplusplus
extern "C"
{
#endif
	NTSTATUS NTAPI NtOpenDirectoryObject(
		_Out_ PHANDLE            DirectoryHandle,
		_In_  ACCESS_MASK        DesiredAccess,
		_In_  POBJECT_ATTRIBUTES ObjectAttributes
	);
	NTSTATUS NTAPI NtQueryDirectoryObject(
		_In_      HANDLE  DirectoryHandle,
		_Out_opt_ PVOID   Buffer,
		_In_      ULONG   Length,
		_In_      BOOLEAN ReturnSingleEntry,
		_In_      BOOLEAN RestartScan,
		_Inout_   PULONG  Context,
		_Out_opt_ PULONG  ReturnLength
	);
#ifdef __cplusplus
};
#endif
