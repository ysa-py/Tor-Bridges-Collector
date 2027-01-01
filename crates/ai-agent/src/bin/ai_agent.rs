//! `ai_agent` binary: route / review / gates / redact / health.
//! Thin wrapper over `ai_agent::cli` (see crates/ai-agent/README.md).

fn main() {
    std::process::exit(ai_agent::cli::main_entry());
}
