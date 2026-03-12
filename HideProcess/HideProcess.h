#pragma once

// Header files --------------------------------------------------------------
#include <Windows.h>
#include <stdio.h>

#include "HideProcessStatus.h"
#include "NtQuerySystemInformation.h"
// Header files end --------------------------------------------------------------

// Debug stuff --------------------------------------------------------------

// Macro for debug messageboxw printing
#ifdef _DEBUG
#define DEBUG_PRINT(msg, ...) \
	do { \
		wchar_t debugMsg[256]; \
		swprintf(debugMsg, sizeof(debugMsg) / sizeof(wchar_t), L"[DEBUG] " msg, __VA_ARGS__); \
		MessageBoxW(NULL, debugMsg, L"Debug", MB_OK | MB_ICONINFORMATION); \
	} while (0)
#else
#define DEBUG_PRINT(msg, ...) do { } while (0)
#endif

// Macro for printing ANSI 
#ifdef _DEBUG
#define DEBUG_PRINTA(msg, ...) \
	do { \
		char debugMsg[256]; \
		snprintf(debugMsg, sizeof(debugMsg), "[DEBUG] " msg, __VA_ARGS__); \
		MessageBoxA(NULL, debugMsg, "Debug", MB_OK | MB_ICONINFORMATION); \
	} while (0)
#else
#define DEBUG_PRINTA(msg, ...) do { } while (0)
#endif

// Debug beep sound
#ifdef _DEBUG
#define DEBUG_BEEP() Beep(750, 100)
#else
#define DEBUG_BEEP() do { } while (0)
#endif

// Debug stuff end --------------------------------------------------------------

// Hook targets --------------------------------------------------------------
#define TARGET_HOOKED_FUNCTION ("NtQuerySystemInformation")
#define TARGET_DLL ("ntdll.dll")
// Hook targets end --------------------------------------------------------------

// Function prototypes --------------------------------------------------------------
HIDEPROCESSSTATUS 
HideProcess(
	DWORD nProcessId
);

HIDEPROCESSSTATUS
HookIAT(
	PSTR pszModuleName,
	PSTR pszFunctionName,
	PVOID pfnHook,
	PVOID *ppfnOriginal
);

HIDEPROCESSSTATUS
UnhookIAT(
	VOID
);

NTSTATUS
NTAPI
HookedNtQuerySystemInformation(
	IN SYSTEM_INFORMATION_CLASS SystemInformationClass,
	OUT PVOID               SystemInformation,
	IN ULONG                SystemInformationLength,
	OUT PULONG              ReturnLength
);
// Function prototypes end --------------------------------------------------------------
