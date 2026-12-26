//! WebRTC video sender: ICE, DTLS and SRTP through str0m over one UDP socket.
use std::io::ErrorKind;
use std::net::{IpAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TryRecvError};
use std::sync::Arc;
use std::time::{Duration, Instant};
use str0m::change::SdpOffer;
use str0m::format::Codec;
use str0m::media::{MediaTime, Mid};
use str0m::net::{Protocol, Receive};
use str0m::{Candidate, Event, Input, Output, Rtc};

pub struct Link {
    frames: SyncSender<Vec<u8>>,
    pub keyframe: Arc<AtomicBool>,
}

impl Link {
    /// Queues an Annex B frame. A full queue drops it and asks for a new key frame.
    pub fn send(&self, frame: Vec<u8>) {
        if self.frames.try_send(frame).is_err() {
            self.keyframe.store(true, SeqCst);
        }
    }
}

/// Answers the browser's offer and starts the media thread. Dropping the Link stops it.
pub fn start(offer: &str, ip: IpAddr) -> Result<(String, Link), Box<dyn std::error::Error>> {
    let socket = UdpSocket::bind((ip, 0))?;
    let mut rtc = Rtc::new(Instant::now());
    rtc.add_local_candidate(Candidate::host(socket.local_addr()?, "udp")?);
    let answer = rtc.sdp_api().accept_offer(SdpOffer::from_sdp_string(offer)?)?.to_sdp_string();
    let (frames, queue) = sync_channel(4);
    let keyframe = Arc::new(AtomicBool::new(false));
    let flag = keyframe.clone();
    std::thread::spawn(move || {
        if let Err(e) = drive(rtc, &socket, &queue, &flag) {
            eprintln!("webrtc: {e}");
        }
    });
    Ok((answer, Link { frames, keyframe }))
}

fn drive(mut rtc: Rtc, socket: &UdpSocket, queue: &Receiver<Vec<u8>>, keyframe: &AtomicBool) -> Result<(), Box<dyn std::error::Error>> {
    let started = Instant::now();
    let mut video: Option<Mid> = None;
    let mut buf = [0u8; 2000];
    while rtc.is_alive() {
        let deadline = loop {
            match rtc.poll_output()? {
                Output::Timeout(t) => break t,
                Output::Transmit(t) => {
                    // A send can fail for one unreachable candidate pair. ICE handles that.
                    let _ = socket.send_to(&t.contents, t.destination);
                }
                Output::Event(Event::MediaAdded(m)) => video = Some(m.mid),
                Output::Event(Event::KeyframeRequest(_)) => keyframe.store(true, SeqCst),
                Output::Event(_) => {}
            }
        };
        match queue.try_recv() {
            Ok(frame) => {
                if let Some(writer) = video.and_then(|mid| rtc.writer(mid)) {
                    let pt = writer.payload_params().find(|p| p.spec().codec == Codec::H264).map(|p| p.pt());
                    if let Some(pt) = pt {
                        let now = Instant::now();
                        let time = MediaTime::from_90khz((now.duration_since(started).as_micros() * 9 / 100) as u64);
                        writer.write(pt, now, time, frame)?;
                        continue;
                    }
                }
            }
            Err(TryRecvError::Disconnected) => return Ok(()),
            Err(TryRecvError::Empty) => {}
        }
        let wait = deadline.saturating_duration_since(Instant::now()).clamp(Duration::from_millis(1), Duration::from_millis(5));
        socket.set_read_timeout(Some(wait))?;
        match socket.recv_from(&mut buf) {
            Ok((n, source)) => {
                if let Ok(contents) = buf[..n].try_into() {
                    let receive = Receive { proto: Protocol::Udp, source, destination: socket.local_addr()?, contents };
                    rtc.handle_input(Input::Receive(Instant::now(), receive))?;
                }
            }
            // Windows reports an ICMP "port unreachable" as ConnectionReset.
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::ConnectionReset) => {}
            Err(e) => return Err(e.into()),
        }
        rtc.handle_input(Input::Timeout(Instant::now()))?;
    }
    Ok(())
}
