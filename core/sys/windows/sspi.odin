#+build windows
package sys_windows

foreign import secur32 "system:secur32.lib"

PSECURITY_STRING :: wstring

SECURITY_STATUS :: HRESULT

SECPKG_CRED_INBOUND  :: 0x00000001
SECPKG_CRED_OUTBOUND :: 0x00000002
SECPKG_CRED_BOTH     :: 0x00000003

SECPKG_ATTR_STREAM_SIZES         :: 4
SECPKG_ATTR_APPLICATION_PROTOCOL :: 35

MAX_PROTOCOL_ID_SIZE :: 0xff

SEC_APPLICATION_PROTOCOL_NEGOTIATION_EXT_NONE :: 0
SEC_APPLICATION_PROTOCOL_NEGOTIATION_EXT_NPN  :: 1
SEC_APPLICATION_PROTOCOL_NEGOTIATION_EXT_ALPN :: 2

SEC_APPLICATION_PROTOCOL_NEGOTIATION_STATUS_NONE                 :: 0
SEC_APPLICATION_PROTOCOL_NEGOTIATION_STATUS_SUCCESS              :: 1
SEC_APPLICATION_PROTOCOL_NEGOTIATION_STATUS_SELECTED_CLIENT_ONLY :: 2

SECURITY_NATIVE_DREP :: 0x00000010

SECBUFFER_VERSION :: 0

SECBUFFER_EMPTY                 :: 0
SECBUFFER_DATA                  :: 1
SECBUFFER_TOKEN                 :: 2
SECBUFFER_EXTRA                 :: 5
SECBUFFER_STREAM_TRAILER        :: 6
SECBUFFER_STREAM_HEADER         :: 7
SECBUFFER_ALERT                 :: 17
SECBUFFER_APPLICATION_PROTOCOLS :: 18

ISC_REQ_DELEGATE               :: 0x00000001
ISC_REQ_MUTUAL_AUTH            :: 0x00000002
ISC_REQ_REPLAY_DETECT          :: 0x00000004
ISC_REQ_SEQUENCE_DETECT        :: 0x00000008
ISC_REQ_CONFIDENTIALITY        :: 0x00000010
ISC_REQ_USE_SESSION_KEY        :: 0x00000020
ISC_REQ_PROMPT_FOR_CREDS       :: 0x00000040
ISC_REQ_USE_SUPPLIED_CREDS     :: 0x00000080
ISC_REQ_ALLOCATE_MEMORY        :: 0x00000100
ISC_REQ_USE_DCE_STYLE          :: 0x00000200
ISC_REQ_DATAGRAM               :: 0x00000400
ISC_REQ_CONNECTION             :: 0x00000800
ISC_REQ_CALL_LEVEL             :: 0x00001000
ISC_REQ_FRAGMENT_SUPPLIED      :: 0x00002000
ISC_REQ_EXTENDED_ERROR         :: 0x00004000
ISC_REQ_STREAM                 :: 0x00008000
ISC_REQ_INTEGRITY              :: 0x00010000
ISC_REQ_IDENTIFY               :: 0x00020000
ISC_REQ_NULL_SESSION           :: 0x00040000
ISC_REQ_MANUAL_CRED_VALIDATION :: 0x00080000
ISC_REQ_FRAGMENT_TO_FIT        :: 0x00200000
ISC_REQ_HTTP                   :: 0x10000000

SecHandle :: struct {
	dwLower: ULONG_PTR,
	dwUpper: ULONG_PTR,
}
PSecHandle :: ^SecHandle

CredHandle  :: distinct SecHandle
PCredHandle :: ^CredHandle

CtxtHandle  :: distinct SecHandle
PCtxtHandle :: ^CtxtHandle

TimeStamp  :: distinct LARGE_INTEGER
PTimeStamp :: ^TimeStamp

SEC_GET_KEY_FN :: #type proc "system" (Arg: rawptr, Principal: rawptr, KeyVar: c_ulong, Key: ^rawptr, Status: ^SECURITY_STATUS)

SecPkgContext_StreamSizes :: struct {
	cbHeader:         c_ulong,
	cbTrailer:        c_ulong,
	cbMaximumMessage: c_ulong,
	cBuffers:         c_ulong,
	cbBlockSize:      c_ulong,
}

SecPkgContext_ApplicationProtocol :: struct {
	ProtoNegoStatus: c_int,
	ProtoNegoExt:    c_int,
	ProtocolIdSize:  u8,
	ProtocolId:      [MAX_PROTOCOL_ID_SIZE]u8,
}

SecBuffer :: struct {
	cbBuffer:   c_ulong,
	BufferType: c_ulong,
	pvBuffer:   rawptr,
}
PSecBuffer :: ^SecBuffer

SecBufferDesc :: struct {
	ulVersion: c_ulong,
	cBuffers:  c_ulong,
	pBuffers:  [^]SecBuffer,
}
PSecBufferDesc :: ^SecBufferDesc

@(default_calling_convention="system")
foreign secur32 {
	AcquireCredentialsHandleW :: proc(
		pPrincipal:       PSECURITY_STRING,
		pPackage:         PSECURITY_STRING,
		fCredentialUse:   c_ulong,
		pvLogonId:        rawptr,
		pAuthData:        rawptr,
		pGetKeyFn:        SEC_GET_KEY_FN,
		pvGetKeyArgument: rawptr,
		phCredentials:    PCredHandle,
		ptsExpiry:        PTimeStamp,
	) -> SECURITY_STATUS ---

	FreeCredentialsHandle :: proc(phCredential: PCredHandle) -> SECURITY_STATUS ---

	InitializeSecurityContextW :: proc(
		phCredential:  PCredHandle,
		phContext:     PCtxtHandle,
		pTargetName:   PSECURITY_STRING,
		fContextReq:   c_ulong,
		Reserved1:     c_ulong,
		TargetDataRep: c_ulong,
		pInput:        PSecBufferDesc,
		Reserved2:     c_ulong,
		phNewContext:  PCtxtHandle,
		pOutput:       PSecBufferDesc,
		pfContextAttr: ^c_ulong,
		ptsExpiry:     PTimeStamp,
	) -> SECURITY_STATUS ---

	DeleteSecurityContext :: proc(phContext: PCtxtHandle) -> SECURITY_STATUS ---

	QueryContextAttributesW :: proc(
		phContext:   PCtxtHandle,
		ulAttribute: c_ulong,
		pBuffer:     rawptr,
	) -> SECURITY_STATUS ---

	EncryptMessage :: proc(
		phContext:    PCtxtHandle,
		fQOP:         c_ulong,
		pMessage:     PSecBufferDesc,
		MessageSeqNo: c_ulong,
	) -> SECURITY_STATUS ---

	DecryptMessage :: proc(
		phContext:    PCtxtHandle,
		pMessage:     PSecBufferDesc,
		MessageSeqNo: c_ulong,
		pfQOP:        ^c_ulong,
	) -> SECURITY_STATUS ---

	ApplyControlToken :: proc(
		phContext: PCtxtHandle,
		pInput:    PSecBufferDesc,
	) -> SECURITY_STATUS ---

	FreeContextBuffer :: proc(pvContextBuffer: PVOID) -> SECURITY_STATUS ---
}
