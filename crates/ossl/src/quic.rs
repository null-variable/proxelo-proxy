//! OpenSSL's TLS 1.3 handshake for a QUIC stack of our own
//! (SSL_set_quic_tls_cbs, OpenSSL 3.5): CRYPTO frame data goes in and out,
//! and the traffic secrets come out, without a record layer.

use std::cell::UnsafeCell;
use std::collections::VecDeque;
use std::ffi::{c_int, c_uchar, c_void};

use foreign_types::ForeignTypeRef;
use openssl::error::ErrorStack;
use openssl::ssl::{Ssl, SslRef};
use openssl_sys as ffi;

/// SSL_AD_INTERNAL_ERROR.
const INTERNAL_ERROR: u8 = 80;

/// The protection levels of a handshake (OSSL_RECORD_PROTECTION_LEVEL_*).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Initial = 0,
    Early = 1,
    Handshake = 2,
    Application = 3,
}

const LEVELS: usize = 4;

#[repr(C)]
struct Dispatch {
    id: c_int,
    function: Option<unsafe extern "C" fn()>,
}

// SAFETY: function addresses, never written.
unsafe impl Sync for Dispatch {}

unsafe extern "C" {
    fn SSL_set_quic_tls_cbs(s: *mut ffi::SSL, qtdis: *const Dispatch, arg: *mut c_void) -> c_int;
    fn SSL_set_quic_tls_transport_params(
        s: *mut ffi::SSL,
        params: *const c_uchar,
        len: usize,
    ) -> c_int;
    fn SSL_set_quic_tls_early_data_enabled(s: *mut ffi::SSL, enabled: c_int) -> c_int;
}

/// What the callbacks fill and read.
#[derive(Default)]
struct State {
    /// Our transport parameters; OpenSSL keeps a pointer to them.
    params: Box<[u8]>,
    /// CRYPTO data not released by OpenSSL yet. It holds a pointer into the
    /// first one between the receive and release calls.
    input: VecDeque<Box<[u8]>>,
    output: [Vec<u8>; LEVELS],
    /// Traffic secrets by level: the peer's and ours.
    secrets: [[Option<Box<[u8]>>; 2]; LEVELS],
    write_level: usize,
    peer_params: Option<Box<[u8]>>,
    alert: Option<u8>,
}

/// The server side of one QUIC connection's TLS handshake.
pub struct QuicTls {
    // Before `state`: freeing it may still call back.
    ssl: Ssl,
    state: Box<UnsafeCell<State>>,
}

// SAFETY: OpenSSL touches the state only inside calls that take `&mut self`;
// `&self` methods only read it.
unsafe impl Send for QuicTls {}
// SAFETY: as above.
unsafe impl Sync for QuicTls {}

unsafe extern "C" fn crypto_send(
    _: *mut ffi::SSL,
    buf: *const c_uchar,
    len: usize,
    consumed: *mut usize,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: `arg` is the connection's State, used by nothing else during
    // the call; `buf` has `len` bytes.
    unsafe {
        let st = &mut *arg.cast::<State>();
        if len > 0 {
            st.output[st.write_level].extend_from_slice(std::slice::from_raw_parts(buf, len));
        }
        *consumed = len;
    }
    1
}

unsafe extern "C" fn crypto_recv(
    _: *mut ffi::SSL,
    buf: *mut *const c_uchar,
    len: *mut usize,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: as in crypto_send; the chunk stays until it is released.
    unsafe {
        let st = &*arg.cast::<State>();
        let chunk = st.input.front().map_or(&[][..], |c| c);
        *buf = chunk.as_ptr();
        *len = chunk.len();
    }
    1
}

unsafe extern "C" fn crypto_release(_: *mut ffi::SSL, _: usize, arg: *mut c_void) -> c_int {
    // SAFETY: as in crypto_send. The whole chunk is released at once.
    unsafe { (*arg.cast::<State>()).input.pop_front() };
    1
}

unsafe extern "C" fn yield_secret(
    _: *mut ffi::SSL,
    level: u32,
    direction: c_int,
    secret: *const c_uchar,
    len: usize,
    arg: *mut c_void,
) -> c_int {
    let (level, write) = (level as usize, usize::from(direction != 0));
    if level >= LEVELS {
        return 0;
    }
    // SAFETY: as in crypto_send; `secret` has `len` bytes.
    unsafe {
        let st = &mut *arg.cast::<State>();
        st.secrets[level][write] = Some(std::slice::from_raw_parts(secret, len).into());
        if write == 1 {
            st.write_level = level;
        }
    }
    1
}

unsafe extern "C" fn got_params(
    _: *mut ffi::SSL,
    params: *const c_uchar,
    len: usize,
    arg: *mut c_void,
) -> c_int {
    // SAFETY: as in crypto_send; `params` has `len` bytes.
    unsafe {
        let p = if len == 0 {
            &[][..]
        } else {
            std::slice::from_raw_parts(params, len)
        };
        (*arg.cast::<State>()).peer_params = Some(p.into());
    }
    1
}

unsafe extern "C" fn alert(_: *mut ffi::SSL, code: c_uchar, arg: *mut c_void) -> c_int {
    // SAFETY: as in crypto_send.
    unsafe { (*arg.cast::<State>()).alert = Some(code) };
    1
}

type Raw = unsafe extern "C" fn();

// SAFETY: OpenSSL casts each back to the type of its function ID.
static CALLBACKS: [Dispatch; 7] = unsafe {
    [
        Dispatch {
            id: 2001,
            function: Some(std::mem::transmute::<*const (), Raw>(
                crypto_send as *const (),
            )),
        },
        Dispatch {
            id: 2002,
            function: Some(std::mem::transmute::<*const (), Raw>(
                crypto_recv as *const (),
            )),
        },
        Dispatch {
            id: 2003,
            function: Some(std::mem::transmute::<*const (), Raw>(
                crypto_release as *const (),
            )),
        },
        Dispatch {
            id: 2004,
            function: Some(std::mem::transmute::<*const (), Raw>(
                yield_secret as *const (),
            )),
        },
        Dispatch {
            id: 2005,
            function: Some(std::mem::transmute::<*const (), Raw>(
                got_params as *const (),
            )),
        },
        Dispatch {
            id: 2006,
            function: Some(std::mem::transmute::<*const (), Raw>(alert as *const ())),
        },
        Dispatch {
            id: 0,
            function: None,
        },
    ]
};

impl QuicTls {
    /// A server handshake on `ssl` that sends the transport parameters
    /// `params`. `early` accepts 0-RTT from clients whose session allows it.
    pub fn accept(mut ssl: Ssl, params: Vec<u8>, early: bool) -> Result<Self, ErrorStack> {
        ssl.set_accept_state();
        let state = Box::new(UnsafeCell::new(State {
            params: params.into(),
            ..State::default()
        }));
        // SAFETY: the state is boxed, so the pointers kept by OpenSSL stay
        // valid until `ssl`, dropped first, is freed.
        unsafe {
            let p = &(*state.get()).params;
            if SSL_set_quic_tls_cbs(ssl.as_ptr(), CALLBACKS.as_ptr(), state.get().cast()) != 1
                || SSL_set_quic_tls_transport_params(ssl.as_ptr(), p.as_ptr(), p.len()) != 1
                || (early && SSL_set_quic_tls_early_data_enabled(ssl.as_ptr(), 1) != 1)
            {
                return Err(ErrorStack::get());
            }
        }
        Ok(Self { ssl, state })
    }

    fn state(&self) -> &State {
        // SAFETY: OpenSSL writes it only inside `&mut self` calls.
        unsafe { &*self.state.get() }
    }

    pub fn ssl(&self) -> &SslRef {
        &self.ssl
    }

    /// Takes CRYPTO data from the peer and goes on with the handshake as
    /// far as it allows. Err is the TLS alert that ends the connection.
    pub fn read(&mut self, data: &[u8]) -> Result<(), u8> {
        if !data.is_empty() {
            self.state.get_mut().input.push_back(data.into());
        }
        // SAFETY: a live connection; no reference to the state is held.
        let failed = unsafe {
            ffi::ERR_clear_error();
            let ssl = self.ssl.as_ptr();
            let r = if ffi::SSL_is_init_finished(ssl) == 1 {
                let mut none = [0u8; 1];
                ffi::SSL_read(ssl, none.as_mut_ptr().cast(), 0)
            } else {
                ffi::SSL_do_handshake(ssl)
            };
            r <= 0
                && !matches!(
                    ffi::SSL_get_error(ssl, r),
                    ffi::SSL_ERROR_NONE | ffi::SSL_ERROR_WANT_READ
                )
        };
        let alert = self.state().alert;
        if failed || alert.is_some() {
            let _ = ErrorStack::get();
            return Err(alert.unwrap_or(INTERNAL_ERROR));
        }
        Ok(())
    }

    /// Moves the CRYPTO data to send at `level` to `out`.
    pub fn write(&mut self, level: Level, out: &mut Vec<u8>) {
        out.append(&mut self.state.get_mut().output[level as usize]);
    }

    /// The traffic secret of `level`, ours when `write`, once there is one.
    pub fn secret(&self, level: Level, write: bool) -> Option<&[u8]> {
        self.state().secrets[level as usize][usize::from(write)].as_deref()
    }

    /// The peer's transport parameters, once its hello was read.
    pub fn peer_params(&self) -> Option<&[u8]> {
        self.state().peer_params.as_deref()
    }

    /// Whether the peer's Finished was verified.
    pub fn finished(&self) -> bool {
        // SAFETY: a read of the connection's state.
        let done = unsafe { ffi::SSL_is_init_finished(self.ssl.as_ptr()) == 1 };
        done && self.secret(Level::Application, false).is_some()
    }
}

impl Drop for QuicTls {
    /// QUIC has no close_notify, and OpenSSL takes the session of a
    /// connection freed without one out of the cache: it could not be
    /// resumed by ID (ssl_session_tickets off).
    fn drop(&mut self) {
        // SAFETY: a live connection; this only sets its flags.
        unsafe {
            ffi::SSL_set_shutdown(
                self.ssl.as_ptr(),
                ffi::SSL_SENT_SHUTDOWN | ffi::SSL_RECEIVED_SHUTDOWN,
            );
        }
    }
}
