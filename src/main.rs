//! `roflkit` CLI — inspect, verify, decrypt, decompress, and extract `.rofl` replay files without a Riot client.

use clap::{Parser, Subcommand};
use colored::Colorize;
use comfy_table::presets::UTF8_FULL_CONDENSED;
use comfy_table::{Cell, Color, ContentArrangement, Table};
use roflkit::{PacketSummary, Replay, SegmentKind, Team};
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Debug, Parser)]
#[command(
    name = "roflkit",
    version,
    about = "Inspect, verify, decrypt, decompress, and extract League of Legends .rofl (ROFL1 & ROFL2) replays without a Riot client.",
    propagate_version = true
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Display match summary and full Blue vs Red scoreboard (fast, metadata-only).
    Inspect {
        /// Path to a .rofl replay file.
        file: PathBuf,
        /// Emit normalized inspection data as JSON.
        #[arg(long)]
        json: bool,
    },

    /// Dump replay metadata JSON to stdout.
    Meta {
        /// Path to a .rofl replay file.
        file: PathBuf,
        /// Emit the untouched raw Riot JSON metadata instead of normalized structs.
        #[arg(long)]
        raw: bool,
        /// Compact single-line JSON output (default is pretty-printed).
        #[arg(long)]
        compact: bool,
    },

    /// Inspect container chunks and keyframes (optionally decompressing to measure sizes).
    Chunks {
        /// Path to a .rofl replay file.
        file: PathBuf,
        /// Decrypt/decompress every segment to compute actual uncompressed sizes and ratios.
        #[arg(long)]
        decompress: bool,
        /// Emit chunk table as JSON.
        #[arg(long)]
        json: bool,
    },

    /// Decrypt/decompress gameplay chunks and inspect framed packet blocks or opcode frequency.
    Packets {
        /// Path to a .rofl replay file.
        file: PathBuf,
        /// Show aggregate packet_id frequency table instead of individual blocks.
        #[arg(long)]
        summary: bool,
        /// Filter to a single packet ID (decimal or 0x-prefixed hex).
        #[arg(long, value_parser = parse_u16_maybe_hex)]
        packet_id: Option<u16>,
        /// Maximum number of rows to print.
        #[arg(long, default_value_t = 40)]
        limit: usize,
        /// Emit output as JSON.
        #[arg(long)]
        json: bool,
    },

    /// Extract metadata JSON and decrypted/decompressed chunk binaries into a directory.
    Extract {
        /// Path to a .rofl replay file.
        file: PathBuf,
        /// Destination output directory.
        #[arg(short, long)]
        out: PathBuf,
        /// Keep chunks compressed/encrypted as stored on disk instead of decrypting/decompressing.
        #[arg(long)]
        raw: bool,
    },

    /// Verify .rofl structural integrity (and optionally full decryption/decompression/framing).
    Verify {
        /// Path to a .rofl replay file.
        file: PathBuf,
        /// Also decrypt, decompress, and validate packet block framing for every chunk.
        #[arg(long)]
        deep: bool,
        /// Emit verification report as JSON.
        #[arg(long)]
        json: bool,
    },

    /// Scan a directory for .rofl files and display a match summary table.
    Scan {
        /// Directory containing .rofl replay files.
        dir: PathBuf,
        /// Emit scan results as JSON.
        #[arg(long)]
        json: bool,
    },
}

fn parse_u16_maybe_hex(s: &str) -> std::result::Result<u16, String> {
    let trimmed = s.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u16::from_str_radix(hex, 16).map_err(|e| e.to_string())
    } else {
        trimmed.parse::<u16>().map_err(|e| e.to_string())
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{} {err}", "error:".red().bold());
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    match cli.command {
        Commands::Inspect { file, json } => cmd_inspect(&file, json),
        Commands::Meta { file, raw, compact } => cmd_meta(&file, raw, compact),
        Commands::Chunks {
            file,
            decompress,
            json,
        } => cmd_chunks(&file, decompress, json),
        Commands::Packets {
            file,
            summary,
            packet_id,
            limit,
            json,
        } => cmd_packets(&file, summary, packet_id, limit, json),
        Commands::Extract { file, out, raw } => cmd_extract(&file, &out, raw),
        Commands::Verify { file, deep, json } => cmd_verify(&file, deep, json),
        Commands::Scan { dir, json } => cmd_scan(&dir, json),
    }
}

#[derive(Serialize)]
struct InspectOutput<'a> {
    file: String,
    file_size: u64,
    format: roflkit::ReplayFormat,
    game_id: Option<u64>,
    match_id: Option<&'a str>,
    metadata: roflkit::ReplayMetadata,
}

fn cmd_inspect(path: &Path, json_out: bool) -> Result<(), Box<dyn std::error::Error>> {
    let replay = Replay::open_metadata(path)?;
    if json_out {
        let payload = InspectOutput {
            file: path.display().to_string(),
            file_size: replay.file_size,
            format: replay.format,
            game_id: replay.game_id(),
            match_id: replay.match_id(),
            metadata: replay.metadata().without_raw(),
        };
        println!("{}", serde_json::to_string_pretty(&payload)?);
        return Ok(());
    }

    let meta = replay.metadata();
    let filename = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("replay.rofl");

    println!(
        "{}  {}  |  {} {}  |  {} {}  |  {} {:.2} MiB",
        filename.bold().yellow(),
        format!("[{}]", replay.format).cyan().bold(),
        "Patch:".dimmed(),
        if meta.game_version.is_empty() {
            "?"
        } else {
            &meta.game_version
        }
        .bold(),
        "Duration:".dimmed(),
        meta.formatted_duration().bold(),
        "Size:".dimmed(),
        replay.file_size as f64 / (1024.0 * 1024.0)
    );

    if let Some(mid) = replay.match_id() {
        println!("{} {mid}", "Match ID:".dimmed());
    } else if let Some(gid) = replay.game_id() {
        println!("{} {gid}", "Game ID:".dimmed());
    }

    let blue_kills = meta.team_kills(Team::Blue);
    let red_kills = meta.team_kills(Team::Red);
    let winner = meta
        .winning_team
        .map_or_else(|| "Unknown".into(), |t| t.to_string());
    println!(
        "{} {} vs {} {}  |  {} {}",
        "Blue".blue().bold(),
        blue_kills.to_string().bold(),
        red_kills.to_string().bold(),
        "Red".red().bold(),
        "Winner:".dimmed(),
        winner.green().bold()
    );

    let mut table = Table::new();
    table
        .load_preset(UTF8_FULL_CONDENSED)
        .set_content_arrangement(ContentArrangement::Dynamic)
        .set_header(vec![
            "Team", "Champion", "Player", "Pos", "K/D/A", "CS", "Gold", "Damage", "Vision",
            "Multi", "Result",
        ]);

    for p in &meta.players {
        let team_cell = match p.team {
            Team::Blue => Cell::new("Blue").fg(Color::Cyan),
            Team::Red => Cell::new("Red").fg(Color::Red),
            Team::Other(id) => Cell::new(format!("T{id}")),
        };
        let mut multis = Vec::new();
        if p.penta_kills > 0 {
            multis.push(format!("{}xPenta", p.penta_kills));
        }
        if p.quadra_kills > 0 {
            multis.push(format!("{}xQuadra", p.quadra_kills));
        }
        if p.triple_kills > 0 {
            multis.push(format!("{}xTriple", p.triple_kills));
        }
        if p.double_kills > 0 {
            multis.push(format!("{}xDouble", p.double_kills));
        }
        let multi_str = if multis.is_empty() {
            "-".to_owned()
        } else {
            multis.join(", ")
        };
        let res_cell = if p.win {
            Cell::new("WIN").fg(Color::Green)
        } else {
            Cell::new("LOSS").fg(Color::DarkGrey)
        };

        table.add_row(vec![
            team_cell,
            Cell::new(&p.champion),
            Cell::new(p.riot_id()),
            Cell::new(if p.position.is_empty() {
                "-"
            } else {
                &p.position
            }),
            Cell::new(p.kda_string()),
            Cell::new(p.creep_score),
            Cell::new(format!("{:.1}k", f64::from(p.gold_earned) / 1000.0)),
            Cell::new(p.damage_to_champions),
            Cell::new(p.vision_score),
            Cell::new(multi_str),
            res_cell,
        ]);
    }

    println!("{table}");
    if let Some(carry) = meta.best_carry() {
        println!(
            "{} {} ({}) — {} KDA, {} dmg",
            "Top carry:".yellow().bold(),
            carry.champion.bold(),
            carry.riot_id(),
            carry.kda_string(),
            carry.damage_to_champions
        );
    }
    Ok(())
}

fn cmd_meta(path: &Path, raw: bool, compact: bool) -> Result<(), Box<dyn std::error::Error>> {
    let replay = Replay::open_metadata(path)?;
    let meta = replay.metadata();
    let out = if raw {
        let val = meta.raw.as_ref().ok_or("raw metadata not available")?;
        if compact {
            serde_json::to_string(val)?
        } else {
            serde_json::to_string_pretty(val)?
        }
    } else {
        let clean = meta.without_raw();
        if compact {
            serde_json::to_string(&clean)?
        } else {
            serde_json::to_string_pretty(&clean)?
        }
    };
    println!("{out}");
    Ok(())
}

#[derive(Serialize)]
struct ChunkRow {
    index: usize,
    id: u32,
    kind: SegmentKind,
    associated_id: u32,
    codec: &'static str,
    stored_bytes: usize,
    decompressed_bytes: Option<usize>,
    block_count: Option<usize>,
}

fn cmd_chunks(
    path: &Path,
    decompress: bool,
    json_out: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let replay = Replay::open_full(path)?;
    let chunks = replay.chunks();
    let mut rows = Vec::with_capacity(chunks.len());

    for ch in &chunks {
        let (decompressed_bytes, block_count) = if decompress {
            let bytes = replay.decompress_segment(ch.index)?;
            let blocks = if ch.kind == SegmentKind::Chunk {
                roflkit::BlockParser::new(&bytes)
                    .parse_all()
                    .ok()
                    .map(|v| v.len())
            } else {
                None
            };
            (Some(bytes.len()), blocks)
        } else {
            (ch.uncompressed_bytes, None)
        };

        rows.push(ChunkRow {
            index: ch.index,
            id: ch.id,
            kind: ch.kind,
            associated_id: ch.associated_id,
            codec: ch.codec,
            stored_bytes: ch.stored_bytes,
            decompressed_bytes,
            block_count,
        });
    }

    if json_out {
        println!("{}", serde_json::to_string_pretty(&rows)?);
        return Ok(());
    }

    let chunk_cnt = rows.iter().filter(|r| r.kind == SegmentKind::Chunk).count();
    let kf_cnt = rows
        .iter()
        .filter(|r| r.kind == SegmentKind::Keyframe)
        .count();
    println!(
        "{} {} segments ({} chunks, {} keyframes)",
        format!("[{}]", replay.format).cyan().bold(),
        rows.len().to_string().bold(),
        chunk_cnt,
        kf_cnt
    );

    let mut table = Table::new();
    table
        .load_preset(UTF8_FULL_CONDENSED)
        .set_content_arrangement(ContentArrangement::Dynamic)
        .set_header(vec![
            "#",
            "ID",
            "Kind",
            "Assoc",
            "Codec",
            "Stored (B)",
            "Uncompressed (B)",
            "Blocks",
        ]);

    for r in &rows {
        table.add_row(vec![
            Cell::new(r.index),
            Cell::new(r.id),
            Cell::new(r.kind.to_string()),
            Cell::new(r.associated_id),
            Cell::new(r.codec),
            Cell::new(r.stored_bytes),
            Cell::new(
                r.decompressed_bytes
                    .map_or_else(|| "-".into(), |v| v.to_string()),
            ),
            Cell::new(r.block_count.map_or_else(|| "-".into(), |v| v.to_string())),
        ]);
    }
    println!("{table}");
    Ok(())
}

fn cmd_packets(
    path: &Path,
    summary_mode: bool,
    packet_id: Option<u16>,
    limit: usize,
    json_out: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let replay = Replay::open_full(path)?;
    let mut blocks = replay.parse_all_chunk_blocks()?;
    if let Some(id) = packet_id {
        blocks.retain(|b| b.packet_id == id);
    }

    if summary_mode {
        let summary = PacketSummary::from_blocks(&blocks);
        if json_out {
            println!("{}", serde_json::to_string_pretty(&summary)?);
            return Ok(());
        }
        println!(
            "{} {} packet blocks | {} distinct packet IDs | {:.2} MiB payload",
            format!("[{}]", replay.format).cyan().bold(),
            summary.total_blocks.to_string().bold(),
            summary.packet_id_counts.len(),
            summary.total_payload_bytes as f64 / (1024.0 * 1024.0)
        );
        if let (Some(min_t), Some(max_t)) = (summary.min_timestamp_s, summary.max_timestamp_s) {
            println!(
                "{} {:.2}s -> {:.2}s",
                "Timestamp range:".dimmed(),
                min_t,
                max_t
            );
        }

        let mut table = Table::new();
        table.load_preset(UTF8_FULL_CONDENSED).set_header(vec![
            "Packet ID (hex)",
            "Packet ID (dec)",
            "Count",
            "Share",
        ]);
        for (id, count) in summary.top_packet_ids(limit) {
            let pct = if summary.total_blocks > 0 {
                (count as f64 / summary.total_blocks as f64) * 100.0
            } else {
                0.0
            };
            table.add_row(vec![
                Cell::new(format!("0x{id:04x}")),
                Cell::new(id),
                Cell::new(count),
                Cell::new(format!("{pct:.2}%")),
            ]);
        }
        println!("{table}");
        return Ok(());
    }

    let shown: Vec<_> = blocks.into_iter().take(limit).collect();
    if json_out {
        println!("{}", serde_json::to_string_pretty(&shown)?);
        return Ok(());
    }

    let mut table = Table::new();
    table.load_preset(UTF8_FULL_CONDENSED).set_header(vec![
        "#",
        "Time (s)",
        "Marker",
        "Packet ID",
        "Param",
        "Payload (B)",
        "Preview (hex)",
    ]);

    for (idx, b) in shown.iter().enumerate() {
        let preview: String = b
            .payload
            .iter()
            .take(12)
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .join(" ");
        table.add_row(vec![
            Cell::new(idx),
            Cell::new(format!("{:.3}", b.timestamp_s)),
            Cell::new(format!("0x{:02x}", b.marker)),
            Cell::new(format!("0x{:04x}", b.packet_id)),
            Cell::new(format!("0x{:08x}", b.param)),
            Cell::new(b.payload.len()),
            Cell::new(if b.payload.len() > 12 {
                format!("{preview} ...")
            } else {
                preview
            }),
        ]);
    }
    println!("{table}");
    Ok(())
}

#[derive(Serialize)]
struct ExtractManifest {
    source_file: String,
    format: roflkit::ReplayFormat,
    game_version: String,
    game_length_ms: u64,
    raw_mode: bool,
    extracted_files: Vec<String>,
}

fn cmd_extract(
    path: &Path,
    out_dir: &Path,
    raw_mode: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let replay = Replay::open_full(path)?;
    fs::create_dir_all(out_dir)?;

    let meta_path = out_dir.join("metadata.json");
    fs::write(
        &meta_path,
        serde_json::to_string_pretty(&replay.metadata().without_raw())?,
    )?;

    let mut extracted_files = vec!["metadata.json".to_owned()];
    let chunks_dir = out_dir.join("segments");
    fs::create_dir_all(&chunks_dir)?;

    let chunks = replay.chunks();
    for ch in &chunks {
        let ext = if raw_mode { "raw" } else { "bin" };
        let fname = format!("{}_{:04}.{}", ch.kind, ch.id, ext);
        let dest = chunks_dir.join(&fname);
        let bytes = if raw_mode {
            match &replay.container {
                roflkit::ReplayContainer::Rofl1(c) => c.segments[ch.index].encrypted_data.clone(),
                roflkit::ReplayContainer::Rofl2(c) => c.chunks[ch.index].data.clone(),
            }
        } else {
            replay.decompress_segment(ch.index)?
        };
        fs::write(&dest, &bytes)?;
        extracted_files.push(format!("segments/{fname}"));
    }

    let manifest = ExtractManifest {
        source_file: path.display().to_string(),
        format: replay.format,
        game_version: replay.metadata().game_version.clone(),
        game_length_ms: replay.metadata().game_length_ms,
        raw_mode,
        extracted_files,
    };
    fs::write(
        out_dir.join("manifest.json"),
        serde_json::to_string_pretty(&manifest)?,
    )?;

    println!(
        "{} Extracted {} segments + metadata -> {}",
        "ok:".green().bold(),
        chunks.len(),
        out_dir.display()
    );
    Ok(())
}

fn cmd_verify(path: &Path, deep: bool, json_out: bool) -> Result<(), Box<dyn std::error::Error>> {
    let report = Replay::verify(path, deep)?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    println!(
        "{} {} | patch {} | {} players | {} segments",
        "VALID".green().bold(),
        report.format.to_string().cyan().bold(),
        report.game_version.bold(),
        report.player_count,
        report.segment_count
    );
    if deep {
        println!(
            "  {} {} segments decompressed, {} packet blocks verified",
            "deep check:".dimmed(),
            report.segments_decompressed,
            report.packet_blocks_verified
        );
    }
    for w in &report.warnings {
        println!("  {} {w}", "warning:".yellow().bold());
    }
    Ok(())
}

#[derive(Serialize)]
struct ScanEntry {
    file: String,
    format: Option<roflkit::ReplayFormat>,
    patch: Option<String>,
    duration: Option<String>,
    players: Option<usize>,
    top_carry: Option<String>,
    error: Option<String>,
}

fn cmd_scan(dir: &Path, json_out: bool) -> Result<(), Box<dyn std::error::Error>> {
    let mut rofl_paths: Vec<PathBuf> = fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|p| {
            p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("rofl"))
        })
        .collect();
    rofl_paths.sort();

    let mut entries = Vec::with_capacity(rofl_paths.len());
    for p in &rofl_paths {
        let name = p
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("?")
            .to_owned();
        match Replay::open_metadata(p) {
            Ok(replay) => {
                let meta = replay.metadata();
                let carry = meta
                    .best_carry()
                    .map(|c| format!("{} ({})", c.champion, c.kda_string()));
                entries.push(ScanEntry {
                    file: name,
                    format: Some(replay.format),
                    patch: meta
                        .patch
                        .clone()
                        .or_else(|| Some(meta.game_version.clone())),
                    duration: Some(meta.formatted_duration()),
                    players: Some(meta.players.len()),
                    top_carry: carry,
                    error: None,
                });
            }
            Err(err) => {
                entries.push(ScanEntry {
                    file: name,
                    format: None,
                    patch: None,
                    duration: None,
                    players: None,
                    top_carry: None,
                    error: Some(err.to_string()),
                });
            }
        }
    }

    if json_out {
        println!("{}", serde_json::to_string_pretty(&entries)?);
        return Ok(());
    }

    if entries.is_empty() {
        println!("No .rofl files found in {}", dir.display());
        return Ok(());
    }

    let mut table = Table::new();
    table
        .load_preset(UTF8_FULL_CONDENSED)
        .set_content_arrangement(ContentArrangement::Dynamic)
        .set_header(vec![
            "File",
            "Format",
            "Patch",
            "Duration",
            "Players",
            "Top Carry / Status",
        ]);

    for e in &entries {
        let status = if let Some(err) = &e.error {
            Cell::new(format!("ERR: {err}")).fg(Color::Red)
        } else {
            Cell::new(e.top_carry.as_deref().unwrap_or("-"))
        };
        table.add_row(vec![
            Cell::new(&e.file),
            Cell::new(e.format.map_or_else(|| "-".into(), |f| f.to_string())),
            Cell::new(e.patch.as_deref().unwrap_or("-")),
            Cell::new(e.duration.as_deref().unwrap_or("-")),
            Cell::new(e.players.map_or_else(|| "-".into(), |n| n.to_string())),
            status,
        ]);
    }
    println!("{table}");
    Ok(())
}
