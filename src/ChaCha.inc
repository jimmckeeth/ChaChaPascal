{ ChaChaPascal - shared compiler configuration.
  Included at the top of every unit (before the "unit" keyword is fine for
  FPC mode switches, but we include it after "unit X;" for Delphi). }

{$IFDEF FPC}
  {$MODE DELPHI}
  {$H+}
  {$ASMMODE INTEL}
  {$IFDEF ENDIAN_BIG}
    {$DEFINE CHACHA_BIG_ENDIAN}
  {$ENDIF}
  {$IFDEF FPC_REQUIRES_PROPER_ALIGNMENT}
    {$DEFINE CHACHA_STRICT_ALIGN}
  {$ENDIF}
{$ENDIF}

// Arithmetic in this library is modular by design.
{$OVERFLOWCHECKS OFF}
{$RANGECHECKS OFF}
{$POINTERMATH ON}

// CHACHA_FAST_LE: little-endian target on which unaligned 32-bit loads and
// stores are cheap and legal, so byte buffers may be accessed as PCardinal.
// Define CHACHA_PORTABLE to force the byte-wise path (used to test it).
{$IFDEF CHACHA_PORTABLE}
  {$DEFINE CHACHA_STRICT_ALIGN}
{$ENDIF}
{$IFNDEF CHACHA_BIG_ENDIAN}
  {$IFNDEF CHACHA_STRICT_ALIGN}
    {$IF defined(CPUX86) or defined(CPUX64) or defined(CPUI386) or defined(CPUX86_64) or defined(CPUAARCH64) or defined(CPUARM64)}
      {$DEFINE CHACHA_FAST_LE}
    {$IFEND}
  {$ENDIF}
{$ENDIF}

// Define CHACHA_PUREPASCAL to disable every platform-specific kernel
// (no such kernels exist yet; reserved for phase 3).
