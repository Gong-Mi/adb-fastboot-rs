//! Byte vectors from AOSP android-17.0.0_r1: file_sync_protocol.h and
//! client/file_sync_client.cpp. Do not derive the expected tags from our codec.

use adb_protocol::{
    build_recv_v2_req, build_send_v2_req, SYNC_DENT_V2, SYNC_FLAG_NONE, SYNC_LSTAT_V2, SYNC_QUIT,
    SYNC_RECV_V2, SYNC_SEND_V2, SYNC_STAT_V2,
};

#[test]
fn v2_sync_ids_match_aosp_fourcc_bytes() {
    for (id, tag) in [
        (SYNC_RECV_V2, *b"RCV2"),
        (SYNC_SEND_V2, *b"SND2"),
        (SYNC_STAT_V2, *b"STA2"),
        (SYNC_LSTAT_V2, *b"LST2"),
        (SYNC_DENT_V2, *b"DNT2"),
        (SYNC_QUIT, *b"QUIT"),
    ] {
        assert_eq!(id.to_le_bytes(), tag, "id {id:#x} has wrong wire tag");
    }
}

#[test]
fn recv_v2_setup_matches_aosp_wire_vector() {
    let mut out = Vec::new();
    build_recv_v2_req("/remote/file", SYNC_FLAG_NONE, &mut out).unwrap();
    // SyncRequest { id, path_length } + path + sync_recv_v2 { id, flags }.
    let expected = [
        b"RCV2".as_slice(),
        &12u32.to_le_bytes(),
        b"/remote/file",
        b"RCV2",
        &0u32.to_le_bytes(),
    ]
    .concat();
    assert_eq!(out, expected);
}

#[test]
fn send_v2_setup_matches_aosp_wire_vector() {
    let mut out = Vec::new();
    build_send_v2_req("/x", 0o100644, SYNC_FLAG_NONE, &mut out).unwrap();
    // SyncRequest { id, path_length } + path + sync_send_v2 { id, mode, flags }.
    let expected = [
        b"SND2".as_slice(),
        &2u32.to_le_bytes(),
        b"/x",
        b"SND2",
        &0o100644u32.to_le_bytes(),
        &0u32.to_le_bytes(),
    ]
    .concat();
    assert_eq!(out, expected);
}
