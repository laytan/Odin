#+build windows
package sys_windows

SCHANNEL_SHUTDOWN :: 1

SCHANNEL_CRED_VERSION   :: 0x00000004
SCH_CREDENTIALS_VERSION :: 0x00000005

UNISP_NAME :: "Microsoft Unified Security Protocol Provider"

SCH_CRED_NO_SYSTEM_MAPPER                    :: 0x00000002
SCH_CRED_NO_SERVERNAME_CHECK                 :: 0x00000004
SCH_CRED_MANUAL_CRED_VALIDATION              :: 0x00000008
SCH_CRED_NO_DEFAULT_CREDS                    :: 0x00000010
SCH_CRED_AUTO_CRED_VALIDATION                :: 0x00000020
SCH_CRED_USE_DEFAULT_CREDS                   :: 0x00000040
SCH_CRED_DISABLE_RECONNECTS                  :: 0x00000080
SCH_CRED_REVOCATION_CHECK_END_CERT           :: 0x00000100
SCH_CRED_REVOCATION_CHECK_CHAIN              :: 0x00000200
SCH_CRED_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT :: 0x00000400
SCH_CRED_IGNORE_NO_REVOCATION_CHECK          :: 0x00000800
SCH_CRED_IGNORE_REVOCATION_OFFLINE           :: 0x00001000
SCH_CRED_RESTRICTED_ROOTS                    :: 0x00002000
SCH_CRED_REVOCATION_CHECK_CACHE_ONLY         :: 0x00004000
SCH_CRED_CACHE_ONLY_URL_RETRIEVAL            :: 0x00008000
SCH_CRED_MEMORY_STORE_CERT                   :: 0x00010000
SCH_CRED_CACHE_ONLY_URL_RETRIEVAL_ON_CREATE  :: 0x00020000
SCH_SEND_ROOT_CERT                           :: 0x00040000
SCH_SHORT_LIFETIME_PROOF                     :: 0x00080000
SCH_USE_STRONG_CRYPTO                        :: 0x00400000
SCH_USE_PRESHAREDKEY_ONLY                    :: 0x00800000
SCH_USE_DTLS_ONLY                            :: 0x01000000
SCH_ALLOW_NULL_ENCRYPTION                    :: 0x02000000

SP_PROT_TLS1_0_SERVER :: 0x00000040
SP_PROT_TLS1_0_CLIENT :: 0x00000080
SP_PROT_TLS1_0        :: SP_PROT_TLS1_0_SERVER | SP_PROT_TLS1_0_CLIENT
SP_PROT_TLS1_1_SERVER :: 0x00000100
SP_PROT_TLS1_1_CLIENT :: 0x00000200
SP_PROT_TLS1_1        :: SP_PROT_TLS1_1_SERVER | SP_PROT_TLS1_1_CLIENT
SP_PROT_TLS1_2_SERVER :: 0x00000400
SP_PROT_TLS1_2_CLIENT :: 0x00000800
SP_PROT_TLS1_2        :: SP_PROT_TLS1_2_SERVER | SP_PROT_TLS1_2_CLIENT
SP_PROT_TLS1_3_SERVER :: 0x00001000
SP_PROT_TLS1_3_CLIENT :: 0x00002000
SP_PROT_TLS1_3        :: SP_PROT_TLS1_3_SERVER | SP_PROT_TLS1_3_CLIENT

SCHANNEL_CRED :: struct {
	dwVersion:               DWORD,
	cCreds:                  DWORD,
	paCred:                  [^]^CERT_CONTEXT,
	hRootStore:              HCERTSTORE,
	cMappers:                DWORD,
	aphMappers:              [^]rawptr,
	cSupportedAlgs:          DWORD,
	palgSupportedAlgs:       [^]ALG_ID,
	grbitEnabledProtocols:   DWORD,
	dwMinimumCipherStrength: DWORD,
	dwMaximumCipherStrength: DWORD,
	dwSessionLifespan:       DWORD,
	dwFlags:                 DWORD,
	dwCredFormat:            DWORD,
}

SCH_CREDENTIALS :: struct {
	dwVersion:         DWORD,
	dwCredFormat:      DWORD,
	cCreds:            DWORD,
	paCred:            [^]^CERT_CONTEXT,
	hRootStore:        HCERTSTORE,
	cMappers:          DWORD,
	aphMappers:        [^]rawptr,
	dwSessionLifespan: DWORD,
	dwFlags:           DWORD,
	cTlsParameters:    DWORD,
	pTlsParameters:    rawptr,
}
