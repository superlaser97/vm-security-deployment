configure_yara() {
  log "Ensuring YARA rule directory exists"
  install -d -m 0750 "$YARA_RULE_DIR"
  log "Add reviewed .yar/.yara rules to $YARA_RULE_DIR; no third-party rules are bundled."
}
