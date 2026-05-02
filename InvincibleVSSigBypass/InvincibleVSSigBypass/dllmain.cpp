// dllmain.cpp : Defines the entry point for the DLL application.
#include "pch.h"

static uintptr_t GetPattern(const char* szPattern, int offset)
{
    uintptr_t addr = 0;
    try {
        addr = (uintptr_t)hook::txn::get_pattern(szPattern, offset);
    }
    TXN_CATCH();

    return addr;
}

extern "C" __declspec(dllexport) void InitializeASI()
{
    uintptr_t pakPat = GetPattern("41 88 46 ? 48 8B 1D", 0);
    uintptr_t ioStorePat = GetPattern("74 ? ? ? ? 48 85 C9 74 ? ? ? ? FF 50 ? 84 C0 74 ? 40 F6 C7", 0);
    if (pakPat && ioStorePat)
    {
        for (int i = 0; i < 4; ++i)
        {
            Memory::VP::Patch<uint8_t>(pakPat + i, 0x90);
        }
        Memory::VP::Patch<uint8_t>(ioStorePat, 0xEB);
    }
    else
    {
        int result = MessageBoxW(nullptr,
            L"Could not patch signatures!\n\n"
            L"One or more code patterns were not found. This either means the game version you're using is not supported or an update broke this script and it has not been updated yet.\n\n"
            L"You can continue launching, but any custom content will not function.\n"
            L"Launch anyway?\n",
            L"IVSSigBypass",
            MB_ICONWARNING | MB_YESNO | MB_SYSTEMMODAL);

        if (result != IDYES)
            ExitProcess(1);
    }
}

BOOL APIENTRY DllMain( HMODULE hModule,
                       DWORD  ul_reason_for_call,
                       LPVOID lpReserved
                     )
{
    switch (ul_reason_for_call)
    {
    case DLL_PROCESS_ATTACH:
    case DLL_THREAD_ATTACH:
    case DLL_THREAD_DETACH:
    case DLL_PROCESS_DETACH:
        break;
    }
    return TRUE;
}

