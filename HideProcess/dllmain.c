// dllmain.cpp : Defines the entry point for the DLL application.
#include "Windows.h"
#include "HideProcess.h"

#define TARGET_PROCESS_ID (1388)

BOOL APIENTRY DllMain( HMODULE hModule,
                       DWORD  ul_reason_for_call,
                       LPVOID lpReserved
                     )
{
    switch (ul_reason_for_call)
    {
    case DLL_PROCESS_ATTACH:
		(VOID)HideProcess(TARGET_PROCESS_ID);
        break;
    case DLL_THREAD_ATTACH:
        break;
    case DLL_THREAD_DETACH:
        break;
    case DLL_PROCESS_DETACH:
		(VOID)UnhookIAT();
        break;
    }
    return TRUE;
}

