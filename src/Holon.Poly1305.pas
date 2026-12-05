unit Holon.Poly1305;

{ ChaChaPascal - Poly1305 one-time authenticator (RFC 8439 section 2.5).

  The arithmetic uses five 26-bit limbs and 32x32->64-bit products (the
  "donna-32" layout), which is portable to every Delphi and FPC target and
  runs in constant time: there are no secret-dependent branches or table
  lookups.

  A Poly1305 key must never be used for more than one message. In practice
  use it through Holon.ChaCha.AEAD, which derives a fresh key per nonce. }

{$I Holon.ChaCha.inc}

interface

uses
  SysUtils, Holon.ChaCha;

const
  POLY1305_KEY_SIZE = 32;
  POLY1305_TAG_SIZE = 16;
  POLY1305_BLOCK_SIZE = 16;

type
  TPoly1305Key = array[0..POLY1305_KEY_SIZE - 1] of Byte;
  TPoly1305Tag = array[0..POLY1305_TAG_SIZE - 1] of Byte;

  { Low-level, allocation-free state. }
  TPoly1305State = record
    R: array[0..4] of Cardinal;
    H: array[0..4] of Cardinal;
    Pad: array[0..3] of Cardinal;
    Buffer: array[0..POLY1305_BLOCK_SIZE - 1] of Byte;
    BufferLen: Integer;
  end;

  { Processes Blocks full 16-byte blocks. HiBit is 1 shl 24 for message
    blocks and 0 for the final, already padded partial block. }
  TPoly1305BlocksProc = procedure(var State: TPoly1305State; Data: PByte;
    Blocks: NativeUInt; HiBit: Cardinal);

var
  Poly1305Blocks: TPoly1305BlocksProc;

procedure Poly1305Init(out State: TPoly1305State; Key: PByte);
procedure Poly1305Update(var State: TPoly1305State; Data: PByte; Len: NativeUInt);
{ Writes the tag and wipes State. }
procedure Poly1305Final(var State: TPoly1305State; Tag: PByte);
procedure Poly1305BlocksPas(var State: TPoly1305State; Data: PByte;
  Blocks: NativeUInt; HiBit: Cardinal);

type
  IPoly1305 = interface
    ['{189FBDB5-2105-4F47-8F7D-4105276E7099}']
    { Start a new message with a fresh one-time key. }
    procedure Init(const Key: TPoly1305Key); overload;
    procedure Init(const Key: TBytes); overload;
    procedure Update(const Data; Count: NativeUInt); overload;
    procedure Update(const Data: TBytes); overload;
    { Finish the message. The instance must be re-initialised afterwards. }
    function Final: TPoly1305Tag;
    function FinalBytes: TBytes;
  end;

  TPoly1305 = class(TInterfacedObject, IPoly1305)
  private
    FState: TPoly1305State;
    FInitialized: Boolean;
    procedure CheckInit;
  public
    constructor Create; overload;
    constructor Create(const Key: TPoly1305Key); overload;
    constructor Create(const Key: TBytes); overload;
    destructor Destroy; override;

    procedure Init(const Key: TPoly1305Key); overload;
    procedure Init(const Key: TBytes); overload;
    procedure Update(const Data; Count: NativeUInt); overload;
    procedure Update(const Data: TBytes); overload;
    function Final: TPoly1305Tag;
    function FinalBytes: TBytes;

    { One-shot helpers. }
    class function Mac(const Key: TPoly1305Key; const Data; Count: NativeUInt): TPoly1305Tag; overload;
    class function Mac(const Key, Data: TBytes): TBytes; overload;
    { Constant-time tag comparison. }
    class function Verify(const A, B: TPoly1305Tag): Boolean;
  end;

implementation

const
  MASK26 = $3FFFFFF;
  HIBIT = Cardinal(1) shl 24;

procedure Poly1305Init(out State: TPoly1305State; Key: PByte);
begin
  // r is clamped as required by the specification.
  State.R[0] := (LoadLE32(Key + 0)) and $3FFFFFF;
  State.R[1] := (LoadLE32(Key + 3) shr 2) and $3FFFF03;
  State.R[2] := (LoadLE32(Key + 6) shr 4) and $3FFC0FF;
  State.R[3] := (LoadLE32(Key + 9) shr 6) and $3F03FFF;
  State.R[4] := (LoadLE32(Key + 12) shr 8) and $00FFFFF;

  State.H[0] := 0;
  State.H[1] := 0;
  State.H[2] := 0;
  State.H[3] := 0;
  State.H[4] := 0;

  State.Pad[0] := LoadLE32(Key + 16);
  State.Pad[1] := LoadLE32(Key + 20);
  State.Pad[2] := LoadLE32(Key + 24);
  State.Pad[3] := LoadLE32(Key + 28);

  State.BufferLen := 0;
end;

procedure Poly1305BlocksPas(var State: TPoly1305State; Data: PByte;
  Blocks: NativeUInt; HiBit: Cardinal);
var
  r0, r1, r2, r3, r4, s1, s2, s3, s4: Cardinal;
  h0, h1, h2, h3, h4, c: Cardinal;
  d0, d1, d2, d3, d4: UInt64;
begin
  r0 := State.R[0]; r1 := State.R[1]; r2 := State.R[2];
  r3 := State.R[3]; r4 := State.R[4];
  s1 := r1 * 5; s2 := r2 * 5; s3 := r3 * 5; s4 := r4 * 5;
  h0 := State.H[0]; h1 := State.H[1]; h2 := State.H[2];
  h3 := State.H[3]; h4 := State.H[4];

  while Blocks > 0 do
  begin
    // h += m
    h0 := h0 + (LoadLE32(Data + 0) and MASK26);
    h1 := h1 + ((LoadLE32(Data + 3) shr 2) and MASK26);
    h2 := h2 + ((LoadLE32(Data + 6) shr 4) and MASK26);
    h3 := h3 + ((LoadLE32(Data + 9) shr 6) and MASK26);
    h4 := h4 + ((LoadLE32(Data + 12) shr 8) or HiBit);

    // h *= r (mod 2^130 - 5)
    d0 := UInt64(h0) * r0 + UInt64(h1) * s4 + UInt64(h2) * s3 + UInt64(h3) * s2 + UInt64(h4) * s1;
    d1 := UInt64(h0) * r1 + UInt64(h1) * r0 + UInt64(h2) * s4 + UInt64(h3) * s3 + UInt64(h4) * s2;
    d2 := UInt64(h0) * r2 + UInt64(h1) * r1 + UInt64(h2) * r0 + UInt64(h3) * s4 + UInt64(h4) * s3;
    d3 := UInt64(h0) * r3 + UInt64(h1) * r2 + UInt64(h2) * r1 + UInt64(h3) * r0 + UInt64(h4) * s4;
    d4 := UInt64(h0) * r4 + UInt64(h1) * r3 + UInt64(h2) * r2 + UInt64(h3) * r1 + UInt64(h4) * r0;

    // partial carry propagation
    c := Cardinal(d0 shr 26); h0 := Cardinal(d0) and MASK26;
    d1 := d1 + c; c := Cardinal(d1 shr 26); h1 := Cardinal(d1) and MASK26;
    d2 := d2 + c; c := Cardinal(d2 shr 26); h2 := Cardinal(d2) and MASK26;
    d3 := d3 + c; c := Cardinal(d3 shr 26); h3 := Cardinal(d3) and MASK26;
    d4 := d4 + c; c := Cardinal(d4 shr 26); h4 := Cardinal(d4) and MASK26;
    h0 := h0 + c * 5; c := h0 shr 26; h0 := h0 and MASK26;
    h1 := h1 + c;

    Inc(Data, POLY1305_BLOCK_SIZE);
    Dec(Blocks);
  end;

  State.H[0] := h0; State.H[1] := h1; State.H[2] := h2;
  State.H[3] := h3; State.H[4] := h4;
end;

procedure Poly1305Update(var State: TPoly1305State; Data: PByte; Len: NativeUInt);
var
  Want, Full: NativeUInt;
begin
  if Len = 0 then
    Exit;
  if State.BufferLen > 0 then
  begin
    Want := POLY1305_BLOCK_SIZE - NativeUInt(State.BufferLen);
    if Want > Len then
      Want := Len;
    Move(Data^, State.Buffer[State.BufferLen], Want);
    Inc(State.BufferLen, Integer(Want));
    Inc(Data, Want);
    Dec(Len, Want);
    if State.BufferLen < POLY1305_BLOCK_SIZE then
      Exit;
    Poly1305Blocks(State, @State.Buffer[0], 1, HIBIT);
    State.BufferLen := 0;
  end;
  Full := Len div POLY1305_BLOCK_SIZE;
  if Full > 0 then
  begin
    Poly1305Blocks(State, Data, Full, HIBIT);
    Inc(Data, Full * POLY1305_BLOCK_SIZE);
    Dec(Len, Full * POLY1305_BLOCK_SIZE);
  end;
  if Len > 0 then
  begin
    Move(Data^, State.Buffer[0], Len);
    State.BufferLen := Integer(Len);
  end;
end;

procedure Poly1305Final(var State: TPoly1305State; Tag: PByte);
var
  h0, h1, h2, h3, h4, c: Cardinal;
  g0, g1, g2, g3, g4, Mask: Cardinal;
  f: UInt64;
  i: Integer;
begin
  if State.BufferLen > 0 then
  begin
    // Final partial block: append a 1 byte, zero-pad, no 2^128 bit.
    i := State.BufferLen;
    State.Buffer[i] := 1;
    Inc(i);
    while i < POLY1305_BLOCK_SIZE do
    begin
      State.Buffer[i] := 0;
      Inc(i);
    end;
    Poly1305Blocks(State, @State.Buffer[0], 1, 0);
  end;

  h0 := State.H[0]; h1 := State.H[1]; h2 := State.H[2];
  h3 := State.H[3]; h4 := State.H[4];

  // fully carry h
  c := h1 shr 26; h1 := h1 and MASK26;
  h2 := h2 + c; c := h2 shr 26; h2 := h2 and MASK26;
  h3 := h3 + c; c := h3 shr 26; h3 := h3 and MASK26;
  h4 := h4 + c; c := h4 shr 26; h4 := h4 and MASK26;
  h0 := h0 + c * 5; c := h0 shr 26; h0 := h0 and MASK26;
  h1 := h1 + c;

  // compute g = h + -p = h - (2^130 - 5)
  g0 := h0 + 5; c := g0 shr 26; g0 := g0 and MASK26;
  g1 := h1 + c; c := g1 shr 26; g1 := g1 and MASK26;
  g2 := h2 + c; c := g2 shr 26; g2 := g2 and MASK26;
  g3 := h3 + c; c := g3 shr 26; g3 := g3 and MASK26;
  g4 := h4 + c;
  g4 := g4 - (Cardinal(1) shl 26);

  // select h if h < p, else g, without branching
  Mask := g4 shr 31;           // 1 if h < p
  Mask := Mask - 1;            // 0 if h < p, all ones otherwise
  g0 := g0 and Mask; g1 := g1 and Mask; g2 := g2 and Mask;
  g3 := g3 and Mask; g4 := g4 and Mask;
  Mask := not Mask;
  h0 := (h0 and Mask) or g0;
  h1 := (h1 and Mask) or g1;
  h2 := (h2 and Mask) or g2;
  h3 := (h3 and Mask) or g3;
  h4 := (h4 and Mask) or g4;

  // h = h mod 2^128, packed into four 32-bit words
  h0 := h0 or (h1 shl 26);
  h1 := (h1 shr 6) or (h2 shl 20);
  h2 := (h2 shr 12) or (h3 shl 14);
  h3 := (h3 shr 18) or (h4 shl 8);

  // tag = (h + pad) mod 2^128
  f := UInt64(h0) + State.Pad[0];
  h0 := Cardinal(f);
  f := UInt64(h1) + State.Pad[1] + (f shr 32);
  h1 := Cardinal(f);
  f := UInt64(h2) + State.Pad[2] + (f shr 32);
  h2 := Cardinal(f);
  f := UInt64(h3) + State.Pad[3] + (f shr 32);
  h3 := Cardinal(f);

  StoreLE32(Tag + 0, h0);
  StoreLE32(Tag + 4, h1);
  StoreLE32(Tag + 8, h2);
  StoreLE32(Tag + 12, h3);

  Wipe(State, SizeOf(State));
end;

{ TPoly1305 }

constructor TPoly1305.Create;
begin
  inherited Create;
end;

constructor TPoly1305.Create(const Key: TPoly1305Key);
begin
  inherited Create;
  Init(Key);
end;

constructor TPoly1305.Create(const Key: TBytes);
begin
  inherited Create;
  Init(Key);
end;

destructor TPoly1305.Destroy;
begin
  Wipe(FState, SizeOf(FState));
  inherited;
end;

procedure TPoly1305.CheckInit;
begin
  if not FInitialized then
    raise EChaChaError.Create('Poly1305: Init must be called with a fresh key before use');
end;

procedure TPoly1305.Init(const Key: TPoly1305Key);
begin
  Poly1305Init(FState, @Key[0]);
  FInitialized := True;
end;

procedure TPoly1305.Init(const Key: TBytes);
begin
  if Length(Key) <> POLY1305_KEY_SIZE then
    raise EChaChaError.CreateFmt('Poly1305 key must be %d bytes', [POLY1305_KEY_SIZE]);
  Poly1305Init(FState, @Key[0]);
  FInitialized := True;
end;

procedure TPoly1305.Update(const Data; Count: NativeUInt);
begin
  CheckInit;
  Poly1305Update(FState, @Data, Count);
end;

procedure TPoly1305.Update(const Data: TBytes);
begin
  CheckInit;
  if Length(Data) > 0 then
    Poly1305Update(FState, @Data[0], Length(Data));
end;

function TPoly1305.Final: TPoly1305Tag;
begin
  CheckInit;
  Poly1305Final(FState, @Result[0]);
  FInitialized := False;
end;

function TPoly1305.FinalBytes: TBytes;
var
  Tag: TPoly1305Tag;
begin
  Tag := Final;
  SetLength(Result, POLY1305_TAG_SIZE);
  Move(Tag[0], Result[0], POLY1305_TAG_SIZE);
end;

class function TPoly1305.Mac(const Key: TPoly1305Key; const Data; Count: NativeUInt): TPoly1305Tag;
var
  S: TPoly1305State;
begin
  Poly1305Init(S, @Key[0]);
  Poly1305Update(S, @Data, Count);
  Poly1305Final(S, @Result[0]);
end;

class function TPoly1305.Mac(const Key, Data: TBytes): TBytes;
var
  S: TPoly1305State;
begin
  if Length(Key) <> POLY1305_KEY_SIZE then
    raise EChaChaError.CreateFmt('Poly1305 key must be %d bytes', [POLY1305_KEY_SIZE]);
  Poly1305Init(S, @Key[0]);
  if Length(Data) > 0 then
    Poly1305Update(S, @Data[0], Length(Data));
  SetLength(Result, POLY1305_TAG_SIZE);
  Poly1305Final(S, @Result[0]);
end;

class function TPoly1305.Verify(const A, B: TPoly1305Tag): Boolean;
begin
  Result := ConstantTimeEqual(@A[0], @B[0], POLY1305_TAG_SIZE);
end;

initialization
  Poly1305Blocks := Poly1305BlocksPas;

end.
