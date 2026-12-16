/*
 * decoy.h - loader-side responder for the port the panel expects.
 *
 * When the payload does not decode (guard tripped, container damaged, wrong
 * host), a closed port on a host the panel says is running is a much louder
 * signal than the game page. The decoy keeps the port answering with the
 * same Driftline headers the real frontend uses, while nothing is decrypted
 * and nothing is loaded.
 */
#ifndef DECOY_H
#define DECOY_H

/* Returns 1 when the responder is (already) serving. Idempotent. */
int decoy_arm(void);

/* 1 when the responder owns the port. */
int decoy_active(void);

/* malloc'd JSON for rt_info(): well formed, intentionally thin. */
char *decoy_info_json(void);

/* 1 when KSRT_MODE=decoy is set (operator self-check, and CI). */
int decoy_forced(void);

#endif /* DECOY_H */
