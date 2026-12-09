use roflkit::{
    build_synthetic_rofl1, build_synthetic_rofl2, encode_blocks, PacketBlock, Replay, ReplayFormat,
    RoflError, SegmentKind, SyntheticSegment, Team,
};
use serde_json::json;
use std::io::Cursor;
use tempfile::tempdir;

fn sample_metadata_json(version: &str) -> serde_json::Value {
    let stats = json!([
        {
            "RIOT_ID_GAME_NAME": "Caps",
            "RIOT_ID_TAG_LINE": "EUW",
            "SKIN": "Sylas",
            "TEAM": "100",
            "INDIVIDUAL_POSITION": "MIDDLE",
            "LEVEL": "18",
            "CHAMPIONS_KILLED": "11",
            "NUM_DEATHS": "2",
            "ASSISTS": "8",
            "DOUBLE_KILLS": "2",
            "TRIPLE_KILLS": "1",
            "QUADRA_KILLS": "0",
            "PENTA_KILLS": "0",
            "MINIONS_KILLED": "240",
            "NEUTRAL_MINIONS_KILLED": "24",
            "GOLD_EARNED": "16450",
            "TOTAL_DAMAGE_DEALT_TO_CHAMPIONS": "34200",
            "TOTAL_DAMAGE_TAKEN": "21000",
            "VISION_SCORE": "32",
            "WARD_PLACED": "12",
            "WARD_KILLED": "5",
            "TURRETS_KILLED": "2",
            "ITEM0": "3152",
            "ITEM1": "3157",
            "WIN": "Win"
        },
        {
            "RIOT_ID_GAME_NAME": "Humanoid",
            "RIOT_ID_TAG_LINE": "EUW",
            "SKIN": "Orianna",
            "TEAM": "200",
            "INDIVIDUAL_POSITION": "MIDDLE",
            "LEVEL": "16",
            "CHAMPIONS_KILLED": "4",
            "NUM_DEATHS": "6",
            "ASSISTS": "5",
            "MINIONS_KILLED": "210",
            "NEUTRAL_MINIONS_KILLED": "10",
            "GOLD_EARNED": "12300",
            "TOTAL_DAMAGE_DEALT_TO_CHAMPIONS": "22100",
            "WIN": "Fail"
        }
    ]);

    json!({
        "gameLength": 1_685_000,
        "gameVersion": version,
        "lastGameChunkId": 2,
        "lastKeyFrameId": 1,
        "statsJson": stats.to_string()
    })
}

fn sample_segments() -> Vec<SyntheticSegment> {
    let chunk1_blocks = vec![
        PacketBlock {
            marker: 0x00,
            timestamp_s: 15.25,
            packet_id: 0x00A1,
            param: 0x4000_0001,
            payload: vec![1, 2, 3, 4, 5],
        },
        PacketBlock {
            marker: 0x00,
            timestamp_s: 16.50,
            packet_id: 0x00B2,
            param: 0x4000_0002,
            payload: vec![0xDE, 0xAD, 0xBE, 0xEF],
        },
    ];
    let chunk2_blocks = vec![PacketBlock {
        marker: 0x00,
        timestamp_s: 45.75,
        packet_id: 0x00A1,
        param: 0x4000_0001,
        payload: vec![9, 8, 7],
    }];

    vec![
        SyntheticSegment {
            id: 1,
            kind: SegmentKind::Chunk,
            next_chunk_id: 0,
            raw_payload: encode_blocks(&chunk1_blocks),
        },
        SyntheticSegment {
            id: 1,
            kind: SegmentKind::Keyframe,
            next_chunk_id: 2,
            raw_payload: vec![0xFF; 64],
        },
        SyntheticSegment {
            id: 2,
            kind: SegmentKind::Chunk,
            next_chunk_id: 0,
            raw_payload: encode_blocks(&chunk2_blocks),
        },
    ]
}

#[test]
fn rofl1_round_trip_encrypt_decrypt_and_blocks() {
    let meta = sample_metadata_json("12.7.433.4138");
    let bytes = build_synthetic_rofl1(4_286_016_580, &meta, &sample_segments()).unwrap();

    // Metadata-only fast open
    let mut cursor = Cursor::new(&bytes);
    let fast = Replay::from_reader_metadata(&mut cursor, bytes.len() as u64).unwrap();
    assert_eq!(fast.format, ReplayFormat::Rofl1);
    assert_eq!(fast.game_id(), Some(4_286_016_580));
    assert_eq!(fast.segment_count(), 0);
    assert_eq!(fast.metadata().patch.as_deref(), Some("12.7"));
    assert_eq!(fast.metadata().players.len(), 2);
    assert_eq!(fast.metadata().winning_team, Some(Team::Blue));
    assert_eq!(fast.metadata().best_carry().unwrap().champion, "Sylas");

    // Full open + Blowfish decrypt + Gzip decompress + packet block framing
    let mut cursor2 = Cursor::new(&bytes);
    let full = Replay::from_reader_full(&mut cursor2, bytes.len() as u64).unwrap();
    assert_eq!(full.segment_count(), 3);

    let blocks = full.parse_all_chunk_blocks().unwrap();
    assert_eq!(blocks.len(), 3);
    assert_eq!(blocks[0].packet_id, 0x00A1);
    assert!((blocks[0].timestamp_s - 15.25).abs() < 1e-6);
    assert_eq!(blocks[1].payload, vec![0xDE, 0xAD, 0xBE, 0xEF]);
    assert_eq!(blocks[2].packet_id, 0x00A1);

    let summary = full.summarize_packets().unwrap();
    assert_eq!(summary.total_blocks, 3);
    assert_eq!(summary.packet_id_counts.get(&0x00A1), Some(&2));
    assert_eq!(summary.packet_id_counts.get(&0x00B2), Some(&1));

    // Disk verify --deep
    let dir = tempdir().unwrap();
    let file_path = dir.path().join("EUW1-4286016580.rofl");
    std::fs::write(&file_path, &bytes).unwrap();
    let report = Replay::verify(&file_path, true).unwrap();
    assert_eq!(report.format, ReplayFormat::Rofl1);
    assert_eq!(report.segments_decompressed, 3);
    assert_eq!(report.packet_blocks_verified, 3);
    assert!(report.warnings.is_empty());
}

#[test]
fn rofl2_round_trip_zstd_and_blocks() {
    let meta = sample_metadata_json("16.21.745.1234");
    let bytes = build_synthetic_rofl2("16.21.745.1234", &meta, &sample_segments()).unwrap();

    let dir = tempdir().unwrap();
    let file_path = dir.path().join("EUW1-7284910321.rofl");
    std::fs::write(&file_path, &bytes).unwrap();

    let fast = Replay::open_metadata(&file_path).unwrap();
    assert_eq!(fast.format, ReplayFormat::Rofl2);
    assert_eq!(fast.match_id(), Some("EUW1_7284910321"));
    assert_eq!(fast.game_id(), Some(7_284_910_321));
    assert_eq!(fast.metadata().patch.as_deref(), Some("16.21"));
    assert_eq!(fast.metadata().formatted_duration(), "28:05");
    assert_eq!(fast.metadata().players[0].creep_score, 264);

    let report = Replay::verify(&file_path, true).unwrap();
    assert_eq!(report.format, ReplayFormat::Rofl2);
    assert_eq!(report.segment_count, 3);
    assert_eq!(report.segments_decompressed, 3);
    assert_eq!(report.packet_blocks_verified, 3);
    assert!(report.warnings.is_empty());

    let full = Replay::open_full(&file_path).unwrap();
    let summary = full.summarize_packets().unwrap();
    assert_eq!(summary.total_blocks, 3);
    assert_eq!(summary.min_timestamp_s, Some(15.25));
    assert_eq!(summary.max_timestamp_s, Some(45.75));
}

#[test]
fn rejects_invalid_and_truncated_files() {
    let mut tiny = Cursor::new(b"RIO");
    let err = Replay::from_reader_metadata(&mut tiny, 3).unwrap_err();
    assert!(matches!(err, RoflError::FileTooSmall { .. }));

    let bad_magic = b"NOTARIOTREPLAYDATA000000000000";
    let mut bad_cur = Cursor::new(bad_magic.as_slice());
    let err2 = Replay::from_reader_metadata(&mut bad_cur, bad_magic.len() as u64).unwrap_err();
    assert!(matches!(err2, RoflError::InvalidSignature(_)));
}
