package main

// Ambient pilots: bot warm-up for the Driftline arena.
//
// Rhythm simulates humans, identity declares bots. An empty arena
// next to a busy port is a feature; a full arena with no
// connections is a lie that collapses on first comparison. So the
// arena is kept warm by ambient bot pilots -- industry practice
// for arena games -- declared in the About text, the docs and the
// startup log. The count follows a diurnal curve with random-walk
// noise, arrivals are a Poisson process, sessions are log-normal,
// and bots yield as humans join. Bots never send packets, never
// invent access-log lines and never explain traffic volume: they
// only remove the "empty room" feature.
//
// One snapshot feeds every surface (health, status, rooms, UDP
// reply), so the numbers cannot disagree. SIM_PLAYERS=0 turns the
// whole layer off and restores the human-only count exactly;
// SIM_LEVEL=quiet|normal|lively scales the curve (low-memory
// deployments default to quiet); SIM_MAX caps bots; SIM_TZ sets
// the diurnal timezone. State is a fixed bot table advanced
// lazily on reads -- no goroutine, no per-bot timer, <64KB.

import (
	"hash/fnv"
	"math"
	"math/rand"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// simLocCache memoises time.LoadLocation: simConfig runs on
// every snapshot read (status/health/rooms/spectate/UDP), and
// with SIM_TZ/TZ set each read re-read tzdata from disk.
var simLocCache sync.Map // string -> *time.Location (nil = bad name)

func simLoadLocation(tz string) *time.Location {
	if v, ok := simLocCache.Load(tz); ok {
		if loc, _ := v.(*time.Location); loc != nil {
			return loc
		}
		return nil
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		simLocCache.Store(tz, (*time.Location)(nil))
		return nil
	}
	simLocCache.Store(tz, loc)
	return loc
}

const (
	simMaxBots      = driftlineCapacity - 4 // always leave human slots
	simRoomCapacity = 16
	simGracePeriod  = 45 * time.Second // cold start stays near-empty
)

var simNames = []string{
	"vex", "mira", "kestrel", "orion", "sable", "juno", "hawk", "lyra",
	"onyx", "rhea", "cinder", "vega", "marlowe", "zephyr", "indigo", "rook",
	"sorrel", "tamsin", "ulric", "wren", "yara", "zeal", "alder", "bex",
	"corin", "della", "ember", "fenn", "garnet", "hollis", "iris", "jory",
	"kael", "lumen", "moss", "nadir", "opal", "pell", "quill", "rowan",
	"soren", "tilda", "umber", "vale", "wisp", "xan", "yonder", "zola",
	"ash", "birch", "clove", "dune", "elm", "flint", "grove", "hazel",
	"isle", "juniper", "keel", "lark", "maple", "north", "osprey", "pine",
}

type simBot struct {
	name   string
	room   int // 0-based arena index
	joined time.Time
	leave  time.Time
	seed   uint64 // trajectory seed (position is lazy, see simBotPos)
}

type simState struct {
	started  time.Time
	lastTick time.Time
	rng      *rand.Rand
	ou       float64 // Ornstein-Uhlenbeck offset from the baseline
	bots     []simBot
	// roomLowSince tracks when each extra room fell below its
	// closing threshold, for the 10-minute hysteresis.
	roomLowSince [3]time.Time
	scoreDay     string
	scoresToday  int
	// lastScoreAt spaces bot scores out: a yield burst (humans
	// fill the room, every bot departs in one step) used to land
	// several bot scores in the same second.
	lastScoreAt time.Time
}

type simConfig struct {
	enabled bool
	level   string
	scale   float64
	maxBots int
	loc     *time.Location
}

func (s *runtimeState) simConfig() simConfig {
	cfg := simConfig{enabled: true, level: "normal", scale: 1, maxBots: simMaxBots, loc: time.Local}
	switch strings.ToLower(strings.TrimSpace(s.getEnv("SIM_PLAYERS", ""))) {
	case "0", "false", "no", "off":
		cfg.enabled = false
	}
	level := strings.ToLower(strings.TrimSpace(s.getEnv("SIM_LEVEL", "")))
	if level == "" && lowMemMode {
		level = "quiet"
	}
	switch level {
	case "quiet":
		cfg.level, cfg.scale = "quiet", 0.45
	case "lively":
		cfg.level, cfg.scale = "lively", 1.7
	case "", "normal":
	default:
		cfg.level = "normal"
	}
	if n, err := strconv.Atoi(strings.TrimSpace(s.getEnv("SIM_MAX", ""))); err == nil {
		if n < 0 {
			n = 0
		}
		if n > simMaxBots {
			n = simMaxBots
		}
		cfg.maxBots = n
	}
	tz := strings.TrimSpace(s.getEnv("SIM_TZ", ""))
	if tz == "" {
		tz = strings.TrimSpace(os.Getenv("TZ"))
	}
	if tz != "" {
		if loc := simLoadLocation(tz); loc != nil {
			cfg.loc = loc
		}
	}
	return cfg
}

// simBaseline is the diurnal target mean (normal level) by local
// hour, cosine-interpolated between anchors; weekends lift and
// shift the peak earlier.
var simAnchors = []struct {
	hour  float64
	value float64
}{
	{0, 2.0}, {3, 0.5}, {7, 1.5}, {10, 3}, {13, 4},
	{16, 5}, {19, 8}, {21, 10}, {23, 6}, {24, 2.0},
}

func simBaseline(t time.Time, scale float64) float64 {
	h := float64(t.Hour()) + float64(t.Minute())/60
	weekend := t.Weekday() == time.Saturday || t.Weekday() == time.Sunday
	if weekend {
		h += 1 // peak an hour earlier
		if h >= 24 {
			h -= 24
		}
	}
	v := simAnchors[len(simAnchors)-1].value
	for i := 0; i+1 < len(simAnchors); i++ {
		a, b := simAnchors[i], simAnchors[i+1]
		if h >= a.hour && h <= b.hour {
			f := (h - a.hour) / (b.hour - a.hour)
			f = 0.5 - 0.5*math.Cos(math.Pi*f)
			v = a.value + (b.value-a.value)*f
			break
		}
	}
	if weekend {
		v *= 1.35
	}
	return v * scale
}

// simSnapshot is the single source of truth every surface reads.
type simSnapshot struct {
	players int
	humans  int
	bots    int
	rooms   []driftlineRoom
}

// snapshot advances the simulation to now and returns the counts.
// Caller must not hold st.mu.
func (s *runtimeState) snapshot(now time.Time) simSnapshot {
	st := s.driftState()
	cfg := s.simConfig()
	seed := s.simSeed() // before st.mu: identity fields live under s.mu
	st.mu.Lock()
	humans := st.playersOnlineLocked(now)
	var departed []simBot
	if cfg.enabled && cfg.maxBots > 0 {
		departed = st.simAdvanceLocked(seed, cfg, now, humans)
	} else if st.sim != nil {
		// SIM_MAX=0 means the same as SIM_PLAYERS=0: the old
		// shape only lowered the target and let the resident
		// bots linger for their whole session tail.
		// Off means off, and the clock stops with it: leaving
		// lastTick behind made re-enabling replay up to two
		// simulated hours in one read -- a burst of arrivals,
		// departures and scores. Advance the tick, clear the
		// room, and restart the cold-start grace on re-open.
		st.sim.bots = nil
		st.sim.lastTick = now
		st.sim.started = now
		st.sim.ou = 0
	}
	bots := 0
	var botRooms [3]int
	if st.sim != nil {
		bots = len(st.sim.bots)
		for _, b := range st.sim.bots {
			if b.room >= 0 && b.room < 3 {
				botRooms[b.room]++
			} else {
				botRooms[0]++
			}
		}
	}
	st.mu.Unlock()

	// Bot scores land through the real score store, after the
	// lock, at a capped rate: the board must be checkable against
	// driftline.json, never seeded. Chronological order:
	// an out-of-order batch could flip the budget day back
	// and reset it (see simMaybeScore's forward-only roll).
	sort.SliceStable(departed, func(i, j int) bool {
		return departed[i].leave.Before(departed[j].leave)
	})
	for _, b := range departed {
		s.simMaybeScore(st, cfg, b, now)
	}

	players := humans + bots
	if players > driftlineCapacity {
		players = driftlineCapacity
	}
	// Room capacities partition the lobby capacity (16+8+8=32),
	// so the room list and the lobby total can never disagree.
	// Bots sit in the rooms pickRoom/rebalanceRooms actually put
	// them in (sequential fill used to report every pilot in
	// arena-1 until it capped, making the room assignment dead
	// code and the distribution a concentration artefact);
	// humans, whose room is unknown, fill arena-1 first.
	rooms := make([]driftlineRoom, 0, 3)
	counts := botRooms
	left := humans
	for i, capacity := range [3]int{16, 8, 8} {
		if counts[i] > capacity {
			left += counts[i] - capacity
			counts[i] = capacity
		}
	}
	for i, capacity := range [3]int{16, 8, 8} {
		add := left
		if room := capacity - counts[i]; add > room {
			add = room
		}
		counts[i] += add
		left -= add
	}
	for i, capacity := range [3]int{16, 8, 8} {
		if i == 0 || counts[i] > 0 {
			rooms = append(rooms, driftlineRoom{
				Name:     "arena-" + strconv.Itoa(i+1),
				Players:  counts[i],
				Capacity: capacity,
			})
		}
	}
	return simSnapshot{players: players, humans: humans, bots: bots, rooms: rooms}
}

func (s *runtimeState) simSeed() int64 {
	// uuid/serverIP are written under s.mu (subscription refresh
	// rewrites serverIP); reading them bare raced those writes.
	s.mu.RLock()
	id := s.uuid + "|" + s.serverIP + "|ambient"
	s.mu.RUnlock()
	h := fnv.New64a()
	_, _ = h.Write([]byte(id))
	return int64(h.Sum64())
}

// simAdvanceLocked steps the simulation in <=2s increments from
// the last read to now (capped catch-up), returning bots that
// departed during the window. Caller holds st.mu.
func (st *driftlineState) simAdvanceLocked(seed int64, cfg simConfig, now time.Time, humans int) []simBot {
	if st.sim == nil {
		st.sim = &simState{
			started:  now,
			lastTick: now,
			rng:      rand.New(rand.NewSource(seed)),
		}
		return nil
	}
	sim := st.sim
	elapsed := now.Sub(sim.lastTick)
	if elapsed <= 0 {
		return nil
	}
	// Cap catch-up at 2 simulated hours; beyond that the curve has
	// moved on and exact history does not matter.
	if elapsed > 2*time.Hour {
		sim.lastTick = now.Add(-2 * time.Hour)
		elapsed = 2 * time.Hour
	}
	// Adaptive step: a fixed 2 s step ran 3600 iterations
	// under st.mu after a 2 h idle gap, stalling the first
	// status poll (and every admission behind mu). Long
	// catch-ups step coarser -- departures/arrivals are
	// minute-scale events -- bounding the loop near 180
	// steps while live reads keep the 2 s grain.
	stepSize := 2 * time.Second
	if elapsed > 6*time.Minute {
		stepSize = elapsed / 180
	}
	var departed []simBot
	for sim.lastTick.Before(now) {
		step := stepSize
		if rem := now.Sub(sim.lastTick); rem < step {
			step = rem
		}
		sim.lastTick = sim.lastTick.Add(step)
		// The human count is evidence about NOW, not
		// about the whole catch-up window: applying the
		// crowd-yield to every historical step yielded
		// bots at backdated leave times (a full room
		// arriving after two idle hours made bots depart
		// two hours ago, with score timestamps to
		// match). Yield therefore applies only at the
		// final step, and target pressure only over
		// the last ten minutes (the room hysteresis
		// scale): long-idle history simulates the empty
		// room, while a five-minute poll cadence still
		// feels the humans holding the room throughout.
		pressureHumans, yieldHumans := 0, 0
		if !sim.lastTick.Before(now.Add(-10 * time.Minute)) {
			pressureHumans = humans
		}
		if !sim.lastTick.Before(now) {
			yieldHumans = humans
		}
		departed = append(departed, sim.stepYield(cfg, sim.lastTick, step, pressureHumans, yieldHumans)...)
	}
	return departed
}

// step advances one tick with the crowd both pressuring
// the target and forcing yield departures.
func (sim *simState) step(cfg simConfig, now time.Time, dt time.Duration, humans int) []simBot {
	return sim.stepYield(cfg, now, dt, humans, humans)
}

// stepYield is step with the two human pressures split:
// humans presses the arrival target, yieldHumans forces
// immediate departures at this tick (catch-up passes it
// only on the final step, see simAdvanceLocked).
func (sim *simState) stepYield(cfg simConfig, now time.Time, dt time.Duration, humans, yieldHumans int) []simBot {
	// Departures first: sessions end on their own schedule; when
	// humans crowd in, bots leave faster (yield, never vanish).
	var departed []simBot
	kept := sim.bots[:0]
	for _, b := range sim.bots {
		if !now.Before(b.leave) {
			departed = append(departed, b)
			continue
		}
		kept = append(kept, b)
	}
	sim.bots = kept

	// Full room: bots yield immediately, not eventually. The
	// snapshot cap used to hide the excess while bots kept
	// their slots, so a full human room still carried bots
	// that no surface admitted to.
	if excess := yieldHumans + len(sim.bots) - driftlineCapacity; excess > 0 {
		// Earliest-leaving bots go first.
		for excess > 0 && len(sim.bots) > 0 {
			earliest := 0
			for i, b := range sim.bots {
				if b.leave.Before(sim.bots[earliest].leave) {
					earliest = i
				}
			}
			// Yield departs NOW, not at its scheduled
			// leave: carrying the future leave into
			// simMaybeScore judged the night gate, the
			// score day and the 20-minute spacing by a
			// moment that had not happened (a 05:50 yield
			// with a 07:20 leave scored through the night
			// gate; lastScoreAt landed in the future and
			// silenced real departures for up to ~2 h).
			b := sim.bots[earliest]
			b.leave = now
			departed = append(departed, b)
			sim.bots = append(sim.bots[:earliest], sim.bots[earliest+1:]...)
			excess--
		}
	}

	if now.Sub(sim.started) < simGracePeriod {
		return departed
	}
	local := now.In(cfg.loc)
	target := simBaseline(local, cfg.scale)
	// OU noise: mean-reverting wander, ~30% of target.
	dtMin := dt.Minutes()
	sim.ou += -0.02*sim.ou*dtMin + sim.rng.NormFloat64()*0.25*math.Sqrt(dtMin)
	if sim.ou > 3 {
		sim.ou = 3
	} else if sim.ou < -3 {
		sim.ou = -3
	}
	target += sim.ou
	// Yield to humans.
	target -= float64(humans) * 1.5
	if target < 0 {
		target = 0
	}
	if target > float64(cfg.maxBots) {
		target = float64(cfg.maxBots)
	}

	// Arrivals: Poisson, rate grows with the gap to target, hard
	// cap ~1 per 90s at normal level (scaled by level).
	gap := target - float64(len(sim.bots))
	if gap > 0 && len(sim.bots) < cfg.maxBots &&
		humans+len(sim.bots) < driftlineCapacity {
		lambda := gap / 600.0 * cfg.scale // per second
		if maxLambda := cfg.scale / 90.0; lambda > maxLambda {
			lambda = maxLambda
		}
		if sim.rng.Float64() < lambda*dt.Seconds() {
			sim.arrive(now, local)
		}
	} else if gap < -1 && len(sim.bots) > 0 {
		// Over target (curve fell, or humans arrived): accelerate
		// the earliest departure instead of evaporating anyone.
		earliest := 0
		for i, b := range sim.bots {
			if b.leave.Before(sim.bots[earliest].leave) {
				earliest = i
			}
		}
		if sim.rng.Float64() < dt.Seconds()/120.0 {
			// Accelerate only: replacing a leave that was
			// already sooner with now+30..120s delayed the
			// departure it meant to hasten.
			if sooner := now.Add(time.Duration(30+sim.rng.Intn(90)) * time.Second); sooner.Before(sim.bots[earliest].leave) {
				sim.bots[earliest].leave = sooner
			}
		}
	}
	sim.rebalanceRooms(now)
	return departed
}

func (sim *simState) arrive(now, local time.Time) {
	used := make(map[string]bool, len(sim.bots))
	for _, b := range sim.bots {
		used[b.name] = true
	}
	name := simNames[sim.rng.Intn(len(simNames))]
	for tries := 0; used[name] && tries < 8; tries++ {
		name = simNames[sim.rng.Intn(len(simNames))]
	}
	if used[name] {
		return
	}
	// Log-normal session: median ~18min, shorter overnight.
	median := 18.0
	if h := local.Hour(); h < 6 {
		median = 10
	}
	mins := median * math.Exp(sim.rng.NormFloat64()*0.7)
	if mins < 2 {
		mins = 2
	}
	if mins > 120 {
		mins = 120
	}
	sim.bots = append(sim.bots, simBot{
		name:   name,
		room:   sim.pickRoom(),
		joined: now,
		leave:  now.Add(time.Duration(mins * float64(time.Minute))),
		seed:   sim.rng.Uint64(),
	})
}

// pickRoom favours busy rooms (weight = occupants+1) so the
// distribution clusters instead of spreading evenly; extra rooms
// only open past the population thresholds.
func (sim *simState) pickRoom() int {
	total := len(sim.bots)
	open := 1
	if total >= 20 {
		open = 3
	} else if total >= 10 {
		open = 2
	}
	// Room capacities partition the lobby (16+8+8): capping
	// every room at 16 put up to 16 bots in an 8-seat room and
	// the snapshot then spilled the excess into other rooms'
	// counts, so placement and reporting disagreed.
	roomCaps := [3]int{simRoomCapacity, 8, 8}
	weights := make([]float64, open)
	sum := 0.0
	for i := 0; i < open; i++ {
		n := 0
		for _, b := range sim.bots {
			if b.room == i {
				n++
			}
		}
		if n >= roomCaps[i] {
			continue
		}
		weights[i] = float64(n + 1)
		sum += weights[i]
	}
	if sum == 0 {
		return 0
	}
	r := sim.rng.Float64() * sum
	for i, w := range weights {
		r -= w
		if r <= 0 {
			return i
		}
	}
	return 0
}

// rebalanceRooms migrates bots out of extra rooms that stayed
// below threshold for 10 minutes (hysteresis, no flicker).
func (sim *simState) rebalanceRooms(now time.Time) {
	total := len(sim.bots)
	for room := 1; room < 3; room++ {
		threshold := 10
		if room == 2 {
			threshold = 20
		}
		if total >= threshold {
			sim.roomLowSince[room] = time.Time{}
			continue
		}
		if sim.roomLowSince[room].IsZero() {
			sim.roomLowSince[room] = now
			continue
		}
		if now.Sub(sim.roomLowSince[room]) < 10*time.Minute {
			continue
		}
		for i := range sim.bots {
			if sim.bots[i].room == room {
				sim.bots[i].room = 0
			}
		}
		sim.roomLowSince[room] = time.Time{}
	}
}

// simMaybeScore writes a departed bot's score through the real
// store, capped at a few per hour and never overnight-heavy.
func (s *runtimeState) simMaybeScore(st *driftlineState, cfg simConfig, b simBot, now time.Time) {
	if !cfg.enabled {
		return
	}
	// No ancient history: a bot whose leave predates the
	// catch-up window (nobody polled for days) must not land
	// a score stamped days ago on the first read back.
	if now.Sub(b.leave) > 2*time.Hour {
		return
	}
	if b.leave.After(now) {
		b.leave = now // defensive: no future departures
	}
	// Night gate and daily budget key on the departure, not
	// the catch-up read that happened to notice it: a bot that
	// left at 03:00 does not score because someone polled at
	// 07:00, and one that left at 23:00 is not silenced by a
	// poll after midnight.
	local := b.leave.In(cfg.loc)
	if h := local.Hour(); h < 6 {
		return
	}
	// Roll first, spend the daily budget only on a score that
	// actually lands: incrementing before the 0.35 roll burned
	// the 24/day cap down to ~8 real scores.
	rng := rand.New(rand.NewSource(int64(b.seed ^ uint64(b.leave.Unix()))))
	if rng.Float64() > 0.35 {
		return
	}
	st.mu.Lock()
	day := local.Format("2006-01-02")
	// Forward-only day roll: a past-day departure
	// processed after a new day opened (concurrent
	// snapshot batches landing out of order) used to flip
	// scoreDay back and reset the new day's budget.
	pastDay := st.sim != nil && st.sim.scoreDay != "" &&
		day < st.sim.scoreDay
	if st.sim != nil && !pastDay && st.sim.scoreDay != day {
		st.sim.scoreDay = day
		st.sim.scoresToday = 0
	}
	// At most one bot score per 20 minutes of event time, so a
	// departure burst cannot concentrate the day's bot scores
	// into one second (and the 24/day budget spreads over the
	// day instead of burning out by mid-morning).
	over := st.sim == nil || pastDay || st.sim.scoresToday >= 24 ||
		(!st.sim.lastScoreAt.IsZero() &&
			b.leave.Sub(st.sim.lastScoreAt) < 20*time.Minute)
	var prevLastScoreAt time.Time
	if !over {
		prevLastScoreAt = st.sim.lastScoreAt
		st.sim.scoresToday++
		st.sim.lastScoreAt = b.leave
	}
	st.mu.Unlock()
	if over {
		return
	}
	score := int(400 + rng.NormFloat64()*250)
	if score < 50 {
		score = 50
	}
	if score > 2000 {
		score = 2000
	}
	// Stamp the departure, not the catch-up batch time.
	// Budget is spent only on a score that lands: a
	// trimmed-off entry (full board) used to burn the
	// daily cap and the spacing slot anyway.
	_, saved, _ := st.addScoreState(s.runtimeDir, b.name,
		score, b.leave.Unix())
	if !saved {
		st.mu.Lock()
		if st.sim != nil && st.sim.scoreDay == day &&
			st.sim.scoresToday > 0 {
			st.sim.scoresToday--
		}
		if st.sim != nil &&
			st.sim.lastScoreAt.Equal(b.leave) {
			// Restore the previous spacing anchor, not
			// zero: clearing it let the next departed
			// bot score immediately, concentrating
			// scores the spacing exists to spread.
			st.sim.lastScoreAt = prevLastScoreAt
		}
		st.mu.Unlock()
	}
}

// simBotPos evaluates a bot's lazy trajectory: waypoint patrol
// with smooth turns and occasional pauses, from (seed, t) only.
func simBotPos(seed uint64, t time.Time) (x, y, heading, speed float64) {
	r := rand.New(rand.NewSource(int64(seed)))
	phase := r.Float64() * math.Pi * 2
	radius := 20 + r.Float64()*35
	period := 40 + r.Float64()*50 // seconds per lap
	sec := float64(t.UnixMilli()) / 1000
	ang := phase + sec*2*math.Pi/period
	// Pause windows: speed dips near fixed phase points.
	speed = 6 + 3*math.Sin(sec/7+phase)
	if math.Sin(sec/23+phase) > 0.92 {
		speed = 0
	}
	x = 50 + radius*math.Cos(ang)
	y = 50 + radius*0.7*math.Sin(ang)
	heading = math.Mod(ang*180/math.Pi+90, 360)
	return x, y, heading, speed
}
