// NIDS++ Dashboard Live Update Script

const POLL_INTERVAL = 5000; // ms

/**
 * Fetch live stats from /api/live-stats and update DOM counters.
 */
async function fetchLiveStats() {
    try {
        const res = await fetch('/api/live-stats');
        if (!res.ok) return;
        const data = await res.json();

        setTextById('total-packets',     data.total_packets     ?? 0);
        setTextById('suspicious-packets', data.suspicious_packets ?? 0);
        setTextById('normal-packets',     data.normal_packets     ?? 0);
        setTextById('blocked-count',      data.blocked_count      ?? 0);
    } catch (err) {
        console.warn('Live stats fetch failed:', err);
    }
}

function setTextById(id, value) {
    const el = document.getElementById(id);
    if (el) el.textContent = value;
}

// Start polling
setInterval(fetchLiveStats, POLL_INTERVAL);
fetchLiveStats();
