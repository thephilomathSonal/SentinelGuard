const API_BASE_URL = "https://sentinelguard-6jvf.onrender.com"; 

let allIncidents = [];
let previousIncidentIds = new Set();
let firstHistoryLoad = true; 


// =========================================================
// DOM HELPER
// =========================================================

function $(id) {
    return document.getElementById(id);
}


// =========================================================
// RISK / ACTION HELPERS
// =========================================================

function getRiskClass(risk) {
    return String(risk || "LOW").toLowerCase();
}

function getActionClass(action) {
    const value = String(action || "").toLowerCase();

    if (value.includes("quarantine")) {
        return "quarantine";
    }

    if (value.includes("monitor")) {
        return "monitor";
    }

    return "allow";
}


// =========================================================
// LOAD DASHBOARD STATISTICS
// =========================================================

async function loadStatistics() {

    try {

        const response = await fetch(
            `${API_BASE_URL}/statistics`
        );

        if (!response.ok) {
            throw new Error("Statistics request failed");
        }

        const data = await response.json();

        const filesScanned =
            data.files_scanned ?? 0;

        const threatsDetected =
            data.threats_detected ?? 0;

        const filesQuarantined =
            data.files_quarantined ?? 0;

        const highRisk =
            data.high_risk ?? 0;


        // Main cards

        if ($("files-scanned")) {
            $("files-scanned").textContent =
                filesScanned;
        }

        if ($("threats-detected")) {
            $("threats-detected").textContent =
                threatsDetected;
        }

        if ($("files-quarantined")) {
            $("files-quarantined").textContent =
                filesQuarantined;
        }

        if ($("high-risk")) {
            $("high-risk").textContent =
                highRisk;
        }


        // Activity summary

        if ($("chart-threat-count")) {
            $("chart-threat-count").textContent =
                threatsDetected;
        }

        if ($("chart-quarantine-count")) {
            $("chart-quarantine-count").textContent =
                filesQuarantined;
        }

        if ($("chart-high-count")) {
            $("chart-high-count").textContent =
                highRisk;
        }


        // Reports

        if ($("report-incidents")) {
            $("report-incidents").textContent =
                threatsDetected;
        }

        if ($("report-quarantine-rate")) {

            const rate =
                threatsDetected > 0
                    ? Math.round(
                        (filesQuarantined /
                            threatsDetected) *
                        100
                    )
                    : 0;

            $("report-quarantine-rate").textContent =
                `${rate}%`;
        }

        if ($("report-high-rate")) {

            const rate =
                threatsDetected > 0
                    ? Math.round(
                        (highRisk /
                            threatsDetected) *
                        100
                    )
                    : 0;

            $("report-high-rate").textContent =
                `${rate}%`;
        }


        updateSecurityPosture(data);

    } catch (error) {

        console.error(
            "SentinelGuard statistics error:",
            error
        );
    }
}


// =========================================================
// SECURITY POSTURE
// =========================================================

function updateSecurityPosture(data) {

    const highRisk =
        data.high_risk ?? 0;

    const threats =
        data.threats_detected ?? 0;


    let posture = 100;

    let title =
        "Monitoring Active";

    let description =
        "SentinelGuard is monitoring the protected filesystem.";


    if (highRisk > 0) {

        posture =
            Math.max(
                35,
                100 - (highRisk * 8)
            );

        title =
            "Threats Require Attention";

        description =
            `${highRisk} high-risk incident(s) require review.`;

    }

    else if (threats > 0) {

        posture = 75;

        title =
            "Threats Detected";

        description =
            "Suspicious activity has been detected and recorded.";
    }


    if ($("posture-score")) {

        $("posture-score").textContent =
            posture;
    }

    if ($("posture-title")) {

        $("posture-title").textContent =
            title;
    }

    if ($("posture-description")) {

        $("posture-description").textContent =
            description;
    }
}


// =========================================================
// LOAD REAL THREAT ACTIVITY
// =========================================================

async function loadThreatActivity() {

    const chart = $("threat-chart");

    if (!chart) {
        return;
    }

    chart.innerHTML = `
        <div class="activity-loading">
            Loading live telemetry...
        </div>
    `;

    try {

        const response =
            await fetch(
                `${API_BASE_URL}/activity`
            );

        if (!response.ok) {
            throw new Error("Activity API failed");
        }

        const data =
            await response.json();

        const hours =
            Array.isArray(data.hours)
                ? data.hours
                : [];

        const incidents =
            Array.isArray(data.incidents)
                ? data.incidents
                : [];

        const highRisk =
            Array.isArray(data.high_risk)
                ? data.high_risk
                : [];

        const quarantined =
            Array.isArray(data.quarantined)
                ? data.quarantined
                : [];


        if (!hours.length) {

            chart.innerHTML = `
                <div class="chart-empty">
                    No security telemetry available yet.
                </div>
            `;

            return;
        }


        const totalIncidents =
            incidents.reduce(
                (a, b) => a + b,
                0
            );

        const totalHighRisk =
            highRisk.reduce(
                (a, b) => a + b,
                0
            );

        const totalQuarantined =
            quarantined.reduce(
                (a, b) => a + b,
                0
            );


        const maxValue =
            Math.max(
                ...incidents,
                ...highRisk,
                ...quarantined,
                1
            );


        chart.innerHTML = `

            <div class="dashboard-activity">

                <div class="dashboard-activity-header">

                    <div>

                        <span class="eyebrow">
                            LIVE TELEMETRY
                        </span>

                        <h3>
                            Last 24 Hours
                        </h3>

                    </div>

                    <span class="live-chip">
                        ● LIVE
                    </span>

                </div>


                <div class="dashboard-chart-area">

                    <div class="chart-y-axis">

                        <span>
                            ${maxValue}
                        </span>

                        <span>
                            ${Math.ceil(maxValue / 2)}
                        </span>

                        <span>
                            0
                        </span>

                    </div>


                    <div class="chart-bars-area">

                        ${hours.map(
                            (hour, index) => {

                                const count =
                                    incidents[index] ?? 0;

                                const high =
                                    highRisk[index] ?? 0;

                                const quarantine =
                                    quarantined[index] ?? 0;


                                const height =
                                    count > 0
                                        ? Math.max(
                                            14,
                                            (
                                                count /
                                                maxValue
                                            ) * 145
                                        )
                                        : 3;


                                return `

                                    <div
                                        class="
                                            dashboard-hour
                                            ${
                                                count > 0
                                                    ? "has-event"
                                                    : ""
                                            }
                                        "
                                        title="
                                            ${hour}
                                            • ${count} incident(s)
                                            • ${high} high risk
                                            • ${quarantine} quarantined
                                        "
                                    >

                                        <div class="dashboard-bar-wrap">

                                            <div
                                                class="
                                                    dashboard-bar
                                                "
                                                style="
                                                    height:
                                                    ${height}px
                                                "
                                            ></div>

                                        </div>


                                        <span>
                                            ${hour}
                                        </span>

                                    </div>

                                `;
                            }
                        ).join("")}

                    </div>

                </div>


                <div class="dashboard-activity-footer">

                    <div class="activity-metric">

                        <span>
                            DETECTED
                        </span>

                        <strong>
                            ${totalIncidents}
                        </strong>

                    </div>


                    <div class="activity-metric danger">

                        <span>
                            HIGH RISK
                        </span>

                        <strong>
                            ${totalHighRisk}
                        </strong>

                    </div>


                    <div class="activity-metric warning">

                        <span>
                            QUARANTINED
                        </span>

                        <strong>
                            ${totalQuarantined}
                        </strong>

                    </div>

                </div>

            </div>
        `;

    } catch (error) {

        console.error(
            "Threat activity error:",
            error
        );

        chart.innerHTML = `
            <div class="chart-empty">
                Threat telemetry is temporarily unavailable.
            </div>
        `;
    }
} 
function showSecurityNotification(
    incident
) {

    let toast =
        $("security-toast");

    if (!toast) {

        toast =
            document.createElement(
                "button"
            );

        toast.id =
            "security-toast";

        toast.className =
            "security-toast";

        document.body.appendChild(
            toast
        );
    }


    toast.innerHTML = `

        <span class="toast-icon">
            !
        </span>

        <span class="toast-content">

            <strong>
                New Security Incident
            </strong>

            <small>
                ${
                    incident.file ||
                    "Unknown file"
                }
                •
                ${
                    incident.risk ||
                    "UNKNOWN"
                }
            </small>

        </span>

        <span class="toast-arrow">
            →
        </span>
    `;


    toast.classList.add(
        "visible"
    );


    toast.onclick = () => {

        openIncidentDetails(
            incident
        );

        toast.classList.remove(
            "visible"
        );
    };


    clearTimeout(
        toast._hideTimer
    );


    toast._hideTimer =
        setTimeout(
            () => {

                toast.classList.remove(
                    "visible"
                );

            },
            7000
        );
} 
// =========================================================
// LOAD HISTORY
// =========================================================

async function loadHistory() {

    try {

        const response =
            await fetch(
                `${API_BASE_URL}/history`
            );


        if (!response.ok) {

            throw new Error(
                "History request failed"
            );
        }


        const data =
            await response.json();
        const incomingIncidents =
    Array.isArray(data.incidents)
        ? data.incidents
        : [];

const incomingIds =
    new Set(
        incomingIncidents
            .map(
                incident =>
                    incident.incident_id
            )
            .filter(Boolean)
    );

if (!firstHistoryLoad) {

    const newIncidents =
        incomingIncidents.filter(
            incident =>
                incident.incident_id &&
                !previousIncidentIds.has(
                    incident.incident_id
                )
        );

    if (newIncidents.length > 0) {

        showSecurityNotification(
            newIncidents[0]
        );
    }
}

previousIncidentIds = incomingIds;
firstHistoryLoad = false;     


        allIncidents =
            Array.isArray(data.incidents)
                ? data.incidents
                    .slice()
                    .reverse()
                : [];


        renderRecentIncidents(
            allIncidents.slice(0, 5)
        );


        renderAllIncidents(
            allIncidents
        );


        renderQuarantine(
            allIncidents
        );


    } catch (error) {

        console.error(
            "SentinelGuard history error:",
            error
        );


        const container =
            $("incident-list");


        if (container) {

            container.innerHTML = `
                <div class="empty-state">
                    Unable to load incident history.
                </div>
            `;
        }
    }
}


// =========================================================
// CREATE INCIDENT CARD 
// =========================================================

function createIncidentCard(
    incident
) {

    const card =
        document.createElement(
            "article"
        );


    card.className =
        "incident-card";


    card.style.cursor =
        "pointer";


    const risk =
        getRiskClass(
            incident.risk
        );


    const actionClass =
        getActionClass(
            incident.action
        );


    const score =
        incident.score ?? 0;


    card.innerHTML = `

        <div class="incident-top">

            <div class="incident-file">

                <div class="file-icon">
                    ⚠
                </div>


                <div class="file-info">

                    <h3>
                        ${
                            incident.file ||
                            "Unknown file"
                        }
                    </h3>


                    <p>

                        ${
                            incident.extension ||
                            "Unknown"
                        }

                        <span>•</span>

                        ${
                            incident.time ||
                            "Unknown time"
                        }

                    </p>

                </div>

            </div>


            <span
                class="
                    risk-badge
                    ${risk}
                "
            >
                ${
                    incident.risk ||
                    "UNKNOWN"
                }
            </span>

        </div>


        <div class="score-heading">

            <span>
                THREAT SCORE
            </span>


            <strong>
                ${score}/100
            </strong>

        </div>


        <div class="score-bar">

            <div
                class="
                    score-fill
                    ${risk}
                "
                style="
                    width:
                    ${Math.min(
                        score,
                        100
                    )}%
                "
            ></div>

        </div>


        <div class="incident-footer">

            <div class="action-block">

                <span class="meta-label">
                    ACTION
                </span>


                <span
                    class="
                        action-badge
                        ${actionClass}
                    "
                >
                    ● ${
                        incident.action ||
                        "UNKNOWN"
                    }
                </span>

            </div>


            <div class="incident-id-block">

                <span class="meta-label">
                    INCIDENT
                </span>


                <strong>
                    ${
                        incident.incident_id ||
                        "N/A"
                    }
                </strong>

            </div>

        </div>
    `;


    card.addEventListener(
        "click",
        () => {

            openIncidentDetails(
                incident
            );

        }
    );


    return card;
}


// =========================================================
// RECENT INCIDENTS
// =========================================================

function renderRecentIncidents(
    incidents
) {

    const container =
        $("incident-list");


    if (!container) {
        return;
    }


    container.innerHTML =
        "";


    if (
        incidents.length === 0
    ) {

        container.innerHTML = `
            <div class="empty-state">
                No incidents detected yet.
            </div>
        `;

        return;
    }


    incidents.forEach(
        (incident) => {

            const card =
                createIncidentCard(
                    incident
                );


            container.appendChild(
                card
            );

        }
    );
}


// =========================================================
// ALL INCIDENTS
// =========================================================

function renderAllIncidents(
    incidents
) {

    const container =
        $("all-incidents");


    if (!container) {
        return;
    }


    container.innerHTML =
        "";


    if (
        incidents.length === 0
    ) {

        container.innerHTML = `
            <div class="empty-state">
                No security incidents recorded.
            </div>
        `;

        return;
    }


    incidents.forEach(
        (incident) => {

            const card =
                createIncidentCard(
                    incident
                );


            container.appendChild(
                card
            );

        }
    );
}


// =========================================================
// QUARANTINE WORKSPACE
// =========================================================

function renderQuarantine(
    incidents
) {

    const container =
        $("quarantine-list");


    if (!container) {
        return;
    }


    const quarantined =
        incidents.filter(
            (incident) => {

                const status =
                    String(
                        incident.status ||
                        ""
                    ).toUpperCase();


                const action =
                    String(
                        incident.action ||
                        ""
                    ).toUpperCase();


                return (
                    status === "QUARANTINED" ||
                    status === "RESTORE_PENDING" ||
                    action === "QUARANTINE"
                );

            }
        );


    container.innerHTML =
        "";


    if (
        quarantined.length === 0
    ) {

        container.innerHTML = `
            <div class="empty-state">

                <strong>
                    No quarantined files
                </strong>

                <br><br>

                SentinelGuard has no files currently
                recorded in quarantine.

            </div>
        `;

        return;
    }


    quarantined.forEach(
        (incident) => {

            const card =
                document.createElement(
                    "div"
                );


            card.className =
                "quarantine-card";


            const restoreState =
                String(
                    incident.status ||
                    ""
                ).toUpperCase() ===
                "RESTORE_PENDING";


            card.innerHTML = `

                <div
                    class="quarantine-main"
                >

                    <div
                        class="
                            quarantine-icon
                        "
                    >
                        ▣
                    </div>


                    <div
                        class="
                            quarantine-info
                        "
                    >

                        <strong>
                            ${
                                incident.file ||
                                "Unknown file"
                            }
                        </strong>


                        <span>

                            ${
                                incident.extension ||
                                "Unknown"
                            }

                            •

                            ${
                                incident.time ||
                                "Unknown time"
                            }

                        </span>


                        <small>

                            Incident
                            ${
                                incident.incident_id ||
                                "N/A"
                            }

                        </small>

                    </div>

                </div>


                <div
                    class="
                        quarantine-risk
                    "
                >

                    <span
                        class="
                            risk-badge
                            high
                        "
                    >
                        ${
                            incident.risk ||
                            "HIGH"
                        }
                    </span>


                    <strong>
                        ${
                            incident.score ??
                            0
                        }/100
                    </strong>


                    <small>

                        ${
                            restoreState
                                ? "RESTORE PENDING"
                                : "QUARANTINED"
                        }

                    </small>

                </div>


                <div
                    class="
                        quarantine-actions
                    "
                >

                    <button
                        type="button"
                        class="
                            review-button
                        "
                        data-incident-id="${
                            incident.incident_id
                        }"
                    >
                        Review
                    </button>


                    <button
                        type="button"
                        class="
                            restore-button
                        "
                        data-incident-id="${
                            incident.incident_id
                        }"
                        ${
                            restoreState
                                ? "disabled"
                                : ""
                        }
                    >

                        ${
                            restoreState
                                ? "Restore Pending"
                                : "Request Restore"
                        }

                    </button>

                </div>
            `;


            // Whole card is interactive
            card.addEventListener(
                "click",
                (event) => {

                    if (
                        event.target.closest(
                            "button"
                        )
                    ) {
                        return;
                    }


                    openIncidentDetails(
                        incident
                    );

                }
            );


            container.appendChild(
                card
            );

        }
    );


    // Review

    container
        .querySelectorAll(
            ".review-button"
        )
        .forEach(
            (button) => {

                button.addEventListener(
                    "click",
                    () => {

                        const incident =
                            allIncidents.find(
                                (item) =>
                                    item.incident_id ===
                                    button.dataset.incidentId
                            );


                        if (incident) {

                            openIncidentDetails(
                                incident
                            );

                        }

                    }
                );

            }
        );


    // Restore

    container
        .querySelectorAll(
            ".restore-button"
        )
        .forEach(
            (button) => {

                button.addEventListener(
                    "click",
                    () => {

                        requestRestore(
                            button.dataset.incidentId
                        );

                    }
                );

            }
        );
}


// =========================================================
// INCIDENT DETAIL DRAWER
// =========================================================

async function openIncidentDetails(
    incident
) {

    const overlay =
        $("incident-overlay");


    if (!overlay) {
        return;
    }


    overlay.classList.remove(
        "hidden"
    );


    $("detail-file-name").textContent =
        incident.file ||
        "Unknown file";


    $("detail-incident-id").textContent =
        incident.incident_id ||
        "N/A";
    // =====================================================
// RESPONSE EXPLANATION
// =====================================================

let responseNotice =
    document.getElementById(
        "detail-response-notice"
    );

if (!responseNotice) {

    responseNotice =
        document.createElement("div");

    responseNotice.id =
        "detail-response-notice";

    responseNotice.className =
        "response-notice";

    $("detail-action")
        ?.parentElement
        ?.appendChild(
            responseNotice
        );
}


const incidentStatus =
    String(
        incident.status || ""
    ).toUpperCase();


if (
    incidentStatus === "RESTORE_PENDING"
) {

    responseNotice.innerHTML = `
        <strong>⏳ RESTORE PENDING</strong>
        <span>
            Your request has been recorded.
            The file has NOT been restored.
        </span>
    `;

}
else if (
    String(incident.action || "").toUpperCase()
        === "QUARANTINE"
) {

    responseNotice.innerHTML = `
        <strong>🛡 FILE QUARANTINED</strong>
        <span>
            SentinelGuard automatically contained
            this HIGH-risk file.
        </span>
    `;

}
else {

    responseNotice.innerHTML = `
        <strong>RESPONSE RECORDED</strong>
        <span>
            SentinelGuard recorded this security decision.
        </span>
    `;
} 

    // Fetch complete incident

    try {

        const response =
            await fetch(
                `${API_BASE_URL}/history/${encodeURIComponent(
                    incident.incident_id
                )}`
            );


        if (!response.ok) {

            throw new Error(
                "Incident detail request failed"
            );
        }


        const result =
            await response.json();


        if (
            !result.found ||
            !result.incident
        ) {

            throw new Error(
                "Incident not found"
            );
        }


        incident =
            result.incident;


    } catch (error) {

        console.error(
            "Incident detail error:",
            error
        );
    }


    // Risk

    const risk =
        getRiskClass(
            incident.risk
        );


    $("detail-risk").textContent =
        incident.risk ||
        "UNKNOWN";


    $("detail-risk").className =
        `risk-badge ${risk}`;


    // Score

    const score =
        incident.score ?? 0;


    $("detail-score").textContent =
        `${score}/100`;


    $("detail-score-fill").style.width =
        `${Math.min(
            score,
            100
        )}%`;


    // File evidence

    $("detail-extension").textContent =
        incident.extension ||
        "N/A";


    $("detail-time").textContent =
        incident.time ||
        "N/A";


    $("detail-sha256").textContent =
        incident.sha256 ||
        "Not available";


    // Response

    const actionClass =
        getActionClass(
            incident.action
        );


    $("detail-action").textContent =
        incident.action ||
        "UNKNOWN";


    $("detail-action").className =
        `detail-action ${actionClass}`;


    // =====================================================
    // TRUST / REVIEW ACTION
    // =====================================================

    let trustButton =
        $("trust-file-button");


    if (!trustButton) {

        trustButton =
            document.createElement(
                "button"
            );


        trustButton.id =
            "trust-file-button";


        trustButton.className =
            "trust-file-button";


        const actionElement =
            $("detail-action");


        if (
            actionElement &&
            actionElement.parentElement
        ) {

            actionElement.parentElement.appendChild(
                trustButton
            );
        }
    }


    const isHighRisk =
        String(
            incident.risk ||
            ""
        ).toUpperCase() ===
        "HIGH";


    const isQuarantined =
        String(
            incident.action ||
            ""
        )
            .toUpperCase()
            .includes(
                "QUARANTINE"
            );


    if (
        isHighRisk &&
        isQuarantined
    ) {

        trustButton.textContent =
            "⚠ Review Before Trusting";


        trustButton.disabled =
            true;


        trustButton.onclick =
            null;


        trustButton.classList.add(
            "trust-disabled"
        );

    } else {

        trustButton.textContent =
            "✓ Trust This File";


        trustButton.disabled =
            false;


        trustButton.classList.remove(
            "trust-disabled"
        );


        trustButton.onclick =
            () => {

                requestTrust(
                    incident.sha256,
                    incident.file
                );

            };
    }


    // =====================================================
    // DETECTION EVIDENCE
    // =====================================================

    const reasonsContainer =
        $("detail-reasons");


    const reasons =
        Array.isArray(
            incident.detection_reasons
        )
            ? incident.detection_reasons
            : [];


    if (reasonsContainer) {

        if (
            reasons.length === 0
        ) {

            reasonsContainer.innerHTML = `
                <div class="detail-placeholder">
                    No rule-level detection evidence
                    was recorded for this incident.
                </div>
            `;

        } else {

            reasonsContainer.innerHTML =
                reasons
                    .map(
                        (reason) => `

                            <div
                                class="
                                    detection-signal
                                "
                            >

                                <span>
                                    ${reason.rule}
                                </span>


                                <strong>
                                    +${reason.points}
                                </strong>

                            </div>
                        `
                    )
                    .join("");
        }
    }


    // =====================================================
    // INCIDENT TIMELINE
    // =====================================================

    const timeline =
        Array.isArray(
            incident.timeline
        )
            ? incident.timeline
            : [];


    let timelineContainer =
        $("detail-timeline");


    // Create once

    if (!timelineContainer) {

        const timelineSection =
            document.createElement(
                "div"
            );


        timelineSection.className =
            "drawer-section";


        timelineSection.innerHTML = `

            <p class="eyebrow">
                INCIDENT TIMELINE
            </p>


            <div
                id="detail-timeline"
                class="
                    incident-timeline
                "
            ></div>

        `;


        const evidenceSection =
            $("detail-sha256")
                ?.closest(
                    ".drawer-section"
                );


        if (evidenceSection) {

            evidenceSection.after(
                timelineSection
            );

        } else {

            overlay
                .querySelector(
                    ".incident-drawer"
                )
                ?.appendChild(
                    timelineSection
                );
        }


        timelineContainer =
            $("detail-timeline");
    }


    // Render timeline

    if (timelineContainer) {

        if (
            timeline.length === 0
        ) {

            timelineContainer.innerHTML = `
                <div
                    class="detail-placeholder"
                >
                    No lifecycle events recorded.
                </div>
            `;

        } else {

            timelineContainer.innerHTML =
                timeline
                    .map(
                        (event, index) => `

                            <div
                                class="
                                    timeline-item
                                "
                            >

                                <div
                                    class="
                                        timeline-marker
                                    "
                                >

                                    ${
                                        index ===
                                        timeline.length - 1
                                            ? "✓"
                                            : "•"
                                    }

                                </div>


                                <div
                                    class="
                                        timeline-content
                                    "
                                >

                                    <strong>

                                        ${
                                            formatTimelineEvent(
                                                event.event
                                            )
                                        }

                                    </strong>


                                    <span>
                                        ${
                                            event.time ||
                                            ""
                                        }
                                    </span>


                                    <small>
                                        ${
                                            event.status ||
                                            ""
                                        }
                                    </small>


                                    ${
                                        event.details
                                            ? `
                                                <p>
                                                    ${
                                                        event.details
                                                    }
                                                </p>
                                            `
                                            : ""
                                    }

                                </div>

                            </div>
                        `
                    )
                    .join("");
        }
    }
}


// =========================================================
// TIMELINE LABELS
// =========================================================

function formatTimelineEvent(
    event
) {

    const labels = {

        FILE_DETECTED:
            "File Detected",

        ANALYSIS_COMPLETED:
            "Analysis Completed",

        QUARANTINE_STARTED:
            "Quarantine Started",

        QUARANTINED:
            "File Quarantined",

        QUARANTINE_FAILED:
            "Quarantine Failed",

        MONITORING_ENABLED:
            "Monitoring Enabled",

        FILE_ALLOWED:
            "File Allowed",

        TRUSTED_FILE_MATCH:
            "Trusted File Match",

        RESTORE_REQUESTED:
            "Restore Requested",

        RESTORE_APPROVED:
            "Restore Approved",

        RESTORE_COMPLETED:
            "File Restored"
    };


    return (
        labels[event] ||
        event ||
        "Security Event"
    );
}


// =========================================================
// CLOSE DRAWER
// =========================================================

function closeIncidentDetails() {

    const overlay =
        $("incident-overlay");


    if (overlay) {

        overlay.classList.add(
            "hidden"
        );
    }
}


$("close-incident")
    ?.addEventListener(
        "click",
        closeIncidentDetails
    );


$("incident-overlay")
    ?.addEventListener(
        "click",
        (event) => {

            if (
                event.target.id ===
                "incident-overlay"
            ) {

                closeIncidentDetails();
            }
        }
    );


// =========================================================
// NAVIGATION
// =========================================================

const sectionMap = {

    overview:
        "overview-section",

    incidents:
        "incidents-section",

    threats:
        "threats-section",

    quarantine:
        "quarantine-section",

    reports:
        "reports-section"
};
// =========================================================
// THREAT ACTIVITY WORKSPACE
// =========================================================

async function loadThreatActivityWorkspace() {

    const container =
        $("large-threat-chart");

    if (!container) {
        return;
    }

    container.innerHTML = `
        <div class="activity-loading">
            Loading security analysis...
        </div>
    `;

    try {

        const [activityResponse, historyResponse] =
            await Promise.all([
                fetch(`${API_BASE_URL}/activity`),
                fetch(`${API_BASE_URL}/history`)
            ]);

        if (!activityResponse.ok) {
            throw new Error("Activity API failed");
        }

        if (!historyResponse.ok) {
            throw new Error("History API failed");
        }

        const activity =
            await activityResponse.json();

        const history =
            await historyResponse.json();

        const incidents =
            Array.isArray(history.incidents)
                ? history.incidents
                : [];

        const hours =
            Array.isArray(activity.hours)
                ? activity.hours
                : [];

        const counts =
            Array.isArray(activity.incidents)
                ? activity.incidents
                : [];

        const highRisk =
            Array.isArray(activity.high_risk)
                ? activity.high_risk
                : [];

        const quarantined =
            Array.isArray(activity.quarantined)
                ? activity.quarantined
                : [];

        const totalIncidents =
            counts.reduce(
                (sum, value) => sum + value,
                0
            );

        const totalHigh =
            highRisk.reduce(
                (sum, value) => sum + value,
                0
            );

        const totalQuarantined =
            quarantined.reduce(
                (sum, value) => sum + value,
                0
            );

        const highCount =
            incidents.filter(
                incident =>
                    String(
                        incident.risk || ""
                    ).toUpperCase() === "HIGH"
            ).length;

        const mediumCount =
            incidents.filter(
                incident =>
                    String(
                        incident.risk || ""
                    ).toUpperCase() === "MEDIUM"
            ).length;

        const lowCount =
            incidents.filter(
                incident =>
                    String(
                        incident.risk || ""
                    ).toUpperCase() === "LOW"
            ).length;


        // Newest first
        const recent =
            incidents
                .slice()
                .reverse()
                .slice(0, 6);


        const maxValue =
            Math.max(
                ...counts,
                ...highRisk,
                ...quarantined,
                1
            );


        container.innerHTML = `

            <div class="threat-workspace">

                <!-- HEADER -->

                <div class="threat-workspace-header">

                    <div>

                        <span class="eyebrow">
                            SECURITY TELEMETRY
                        </span>

                        <h3>
                            Threat Activity Analysis
                        </h3>

                        <p>
                            Live aggregation of SentinelGuard
                            incident and response telemetry.
                        </p>

                    </div>


                    <button
                        id="refresh-threat-workspace"
                        class="text-button"
                    >
                        ↻ Refresh
                    </button>

                </div>


                <!-- SUMMARY -->

                <div class="threat-summary-grid">

                    <div class="threat-summary-card">

                        <span>
                            TOTAL INCIDENTS
                        </span>

                        <strong>
                            ${totalIncidents}
                        </strong>

                    </div>


                    <div class="threat-summary-card danger">

                        <span>
                            HIGH RISK
                        </span>

                        <strong>
                            ${totalHigh}
                        </strong>

                    </div>


                    <div class="threat-summary-card warning">

                        <span>
                            QUARANTINED
                        </span>

                        <strong>
                            ${totalQuarantined}
                        </strong>

                    </div>

                </div>


                <!-- CHART + DISTRIBUTION -->

                <div class="threat-analysis-grid">

                    <div class="panel">

                        <div class="panel-heading">

                            <div>

                                <span class="eyebrow">
                                    LAST 24 HOURS
                                </span>

                                <h3>
                                    Incident Timeline
                                </h3>

                            </div>

                        </div>


                        <div
                            class="workspace-chart"
                        >

                            ${hours.map(
                                (hour, index) => {

                                    const count =
                                        counts[index] ?? 0;

                                    const height =
                                        count > 0
                                            ? Math.max(
                                                18,
                                                (
                                                    count /
                                                    maxValue
                                                ) * 150
                                            )
                                            : 3;

                                    return `
                                        <div
                                            class="
                                                workspace-hour
                                                ${
                                                    count > 0
                                                        ? "active"
                                                        : ""
                                                }
                                            "
                                            title="${hour} • ${count} incident(s)"
                                        >

                                            <div
                                                class="
                                                    workspace-bar
                                                "
                                                style="
                                                    height:
                                                    ${height}px
                                                "
                                            ></div>

                                            <span>
                                                ${hour}
                                            </span>

                                        </div>
                                    `;
                                }
                            ).join("")}

                        </div>

                    </div>


                    <div class="panel">

                        <div class="panel-heading">

                            <div>

                                <span class="eyebrow">
                                    RISK DISTRIBUTION
                                </span>

                                <h3>
                                    Classification
                                </h3>

                            </div>

                        </div>


                        <div
                            class="risk-distribution"
                        >

                            <div class="risk-row">

                                <div>
                                    <span>
                                        HIGH
                                    </span>

                                    <strong>
                                        ${highCount}
                                    </strong>
                                </div>

                                <div class="risk-track">

                                    <div
                                        class="
                                            risk-fill
                                            high
                                        "
                                        style="
                                            width:${
                                                incidents.length > 0
                                                    ? (
                                                        highCount /
                                                        incidents.length
                                                    ) * 100
                                                    : 0
                                            }%
                                        "
                                    ></div>

                                </div>

                            </div>


                            <div class="risk-row">

                                <div>
                                    <span>
                                        MEDIUM
                                    </span>

                                    <strong>
                                        ${mediumCount}
                                    </strong>
                                </div>

                                <div class="risk-track">

                                    <div
                                        class="
                                            risk-fill
                                            medium
                                        "
                                        style="
                                            width:${
                                                incidents.length > 0
                                                    ? (
                                                        mediumCount /
                                                        incidents.length
                                                    ) * 100
                                                    : 0
                                            }%
                                        "
                                    ></div>

                                </div>

                            </div>


                            <div class="risk-row">

                                <div>
                                    <span>
                                        LOW
                                    </span>

                                    <strong>
                                        ${lowCount}
                                    </strong>
                                </div>

                                <div class="risk-track">

                                    <div
                                        class="
                                            risk-fill
                                            low
                                        "
                                        style="
                                            width:${
                                                incidents.length > 0
                                                    ? (
                                                        lowCount /
                                                        incidents.length
                                                    ) * 100
                                                    : 0
                                            }%
                                        "
                                    ></div>

                                </div>

                            </div>

                        </div>

                    </div>

                </div>


                <!-- RECENT ACTIVITY -->

                <div class="panel">

                    <div class="panel-heading">

                        <div>

                            <span class="eyebrow">
                                EVENT STREAM
                            </span>

                            <h3>
                                Recent Security Activity
                            </h3>

                        </div>

                    </div>


                    <div
                        class="activity-event-list"
                    >

                        ${
                            recent.length === 0
                                ? `
                                    <div class="empty-state">
                                        No security activity recorded yet.
                                    </div>
                                  `
                                : recent.map(
                                    incident => `
                                        <button
                                            type="button"
                                            class="
                                                activity-event
                                            "
                                            data-incident-id="${
                                                incident.incident_id
                                            }"
                                        >

                                            <span
                                                class="
                                                    activity-event-dot
                                                    ${
                                                        getRiskClass(
                                                            incident.risk
                                                        )
                                                    }
                                                "
                                            ></span>


                                            <span
                                                class="
                                                    activity-event-main
                                                "
                                            >

                                                <strong>
                                                    ${
                                                        incident.file ||
                                                        "Unknown file"
                                                    }
                                                </strong>

                                                <small>
                                                    ${
                                                        incident.time ||
                                                        "Unknown time"
                                                    }
                                                    •
                                                    ${
                                                        incident.action ||
                                                        "UNKNOWN"
                                                    }
                                                </small>

                                            </span>


                                            <span
                                                class="
                                                    risk-badge
                                                    ${getRiskClass(
                                                        incident.risk
                                                    )}
                                                "
                                            >
                                                ${
                                                    incident.risk ||
                                                    "UNKNOWN"
                                                }
                                            </span>

                                        </button>
                                    `
                                ).join("")
                        }

                    </div>

                </div>

            </div>
        `;


        // -------------------------------------------------
        // Workspace refresh button
        // -------------------------------------------------

        $(
            "refresh-threat-workspace"
        )?.addEventListener(
            "click",
            () => {
                loadThreatActivityWorkspace();
            }
        );


        // -------------------------------------------------
        // Click activity event → investigation drawer
        // -------------------------------------------------

        container
            .querySelectorAll(
                ".activity-event"
            )
            .forEach(
                button => {

                    button.addEventListener(
                        "click",
                        () => {

                            const incident =
                                allIncidents.find(
                                    item =>
                                        item.incident_id ===
                                        button.dataset.incidentId
                                );

                            if (incident) {

                                openIncidentDetails(
                                    incident
                                );
                            }
                        }
                    );
                }
            );


    } catch (error) {

        console.error(
            "Threat workspace error:",
            error
        );

        container.innerHTML = `
            <div class="empty-state">
                Unable to load security telemetry.
            </div>
        `;
    }
} 

function showSection(
    sectionName
) { 
    currentSection = sectionName;

    Object.values(
        sectionMap
    ).forEach(
        (id) => {

            const section =
                $(id);


            if (section) {

                section.classList.add(
                    "hidden-section"
                );
            }
        }
    );


    const target =
        $(
            sectionMap[
                sectionName
            ]
        );


    if (target) {

        target.classList.remove(
            "hidden-section"
        );
    }


    document
        .querySelectorAll(
            ".nav-item"
        )
        .forEach(
            (button) => {

                button.classList.toggle(
                    "active",
                    button.dataset.section ===
                    sectionName
                );
            }
        );
}


// Navigation click handlers

document
    .querySelectorAll(
        ".nav-item"
    )
    .forEach(
        (button) => {

            button.addEventListener(
    "click",
    async () => {

        const section =
            button.dataset.section;

        showSection(section);

        if (section === "threats") {
            await loadThreatActivityWorkspace();
        }

    }
);
        }); 


// =========================================================
// VIEW ALL INCIDENTS
// =========================================================

$("view-all-incidents")
    ?.addEventListener(
        "click",
        () => {

            showSection(
                "incidents"
            );
        }
    );


// =========================================================
// INCIDENT SEARCH
// =========================================================

$("incident-search")
    ?.addEventListener(
        "input",
        (event) => {

            const query =
                event.target.value
                    .trim()
                    .toLowerCase();


            const filtered =
                allIncidents.filter(
                    (incident) => {

                        const searchableText = [

                            incident.file,

                            incident.extension,

                            incident.risk,

                            incident.action,

                            incident.incident_id,

                            incident.sha256,

                            incident.status

                        ]
                            .join(" ")
                            .toLowerCase();


                        return searchableText.includes(
                            query
                        );

                    }
                );


            renderAllIncidents(
                filtered
            );
        }
    );


// =========================================================
// STAT CARD INTERACTIONS
// =========================================================

const statCards =
    document.querySelectorAll(
        ".stat-card"
    );


if (
    statCards.length >= 4
) {

    statCards[0].addEventListener(
        "click",
        () => showSection(
            "incidents"
        )
    );


    statCards[1].addEventListener(
        "click",
        () => showSection(
            "incidents"
        )
    );


    statCards[2].addEventListener(
        "click",
        () => showSection(
            "quarantine"
        )
    );


    statCards[3].addEventListener(
        "click",
        () => showSection(
            "incidents"
        )
    );


    statCards.forEach(
        (card) => {

            card.style.cursor =
                "pointer";
        }
    );
}


// =========================================================
// REFRESH DASHBOARD
// =========================================================

$("refresh-dashboard")
    ?.addEventListener(
        "click",
        async () => {

            const button =
                $("refresh-dashboard");


            if (button) {

                button.style.transform =
                    "rotate(180deg)";
            }


            await loadStatistics();

            await loadHistory();

            await loadThreatActivity();


            setTimeout(
                () => {

                    if (button) {

                        button.style.transform =
                            "";
                    }

                },
                300
            );
        }
    );


// =========================================================
// REQUEST RESTORE
// =========================================================

async function requestRestore(incidentId) {

    const confirmed = window.confirm(
        "Request restoration review for this quarantined file?\n\n" +
        "SentinelGuard will NOT automatically restore the file."
    );

    if (!confirmed) {
        return;
    }

    try {

        const response = await fetch(
            `${API_BASE_URL}/history/${encodeURIComponent(
                incidentId
            )}/restore-request`,
            {
                method: "POST"
            }
        );

        const result = await response.json();

        if (!response.ok || !result.success) {

            alert(
                result.message ||
                "Restore request failed."
            );

            return;
        }

        // -------------------------------------------------
        // Refresh backend-backed state
        // -------------------------------------------------

        await Promise.all([
            loadStatistics(),
            loadHistory(),
            loadThreatActivity()
        ]);

        // -------------------------------------------------
        // Re-fetch the specific incident
        // -------------------------------------------------

        const detailResponse = await fetch(
            `${API_BASE_URL}/history/${encodeURIComponent(
                incidentId
            )}`
        );

        if (detailResponse.ok) {

            const detailResult =
                await detailResponse.json();

            if (
                detailResult.found &&
                detailResult.incident
            ) {

                // Update the incident in local memory
                const index =
                    allIncidents.findIndex(
                        incident =>
                            incident.incident_id ===
                            incidentId
                    );

                if (index !== -1) {

                    allIncidents[index] =
                        detailResult.incident;
                }

                // Refresh quarantine workspace
                renderQuarantine(
                    allIncidents
                );

                // Open updated incident immediately
                await openIncidentDetails(
                    detailResult.incident
                );
            }
        }

    } catch (error) {

        console.error(
            "Restore request error:",
            error
        );

        alert(
            "Could not contact SentinelGuard API."
        );
    }
} 
         
// =========================================================
// TRUST FILE
// =========================================================

async function requestTrust(
    sha256,
    fileName
) {

    if (!sha256) {

        alert(
            "SHA-256 is unavailable for this file."
        );

        return;
    }


    const confirmed =
        window.confirm(
            `Trust "${fileName}" by its SHA-256 hash?\n\n` +
            "Future files with the same SHA-256 will be treated as trusted.\n\n" +
            "Only trust files you recognize."
        );


    if (!confirmed) {
        return;
    }


    try {

        const params =
            new URLSearchParams({

                sha256:
                    sha256,

                file_name:
                    fileName || ""

            });


        const response =
            await fetch(
                `${API_BASE_URL}/trusted?${params.toString()}`,
                {
                    method: "POST"
                }
            );


        const result =
            await response.json();


        if (
            !response.ok ||
            !result.success
        ) {

            alert(
                result.message ||
                "Could not add file to trusted list."
            );

            return;
        }


        alert(
            "File added to the trusted allowlist."
        );


    } catch (error) {

        console.error(
            "Trust file error:",
            error
        );


        alert(
            "Could not connect to SentinelGuard API."
        );
    }
}
// =========================================================
// LIVE SECURITY MONITORING
// =========================================================

let currentSection = "overview";
let liveRefreshTimer = null;
let refreshInProgress = false;


async function refreshLiveSecurityData() {

    // Don't refresh while the browser tab is hidden.
    if (document.hidden) {
        return;
    }

    // Prevent overlapping API refreshes.
    if (refreshInProgress) {
        return;
    }

    refreshInProgress = true;

    try {

        await Promise.all([
            loadStatistics(),
            loadHistory(),
            loadThreatActivity()
        ]);

        // If user is currently viewing Threat Activity,
        // refresh its detailed workspace too.
        if (currentSection === "threats") {
            await loadThreatActivityWorkspace();
        }

    } catch (error) {

        console.error(
            "Live SentinelGuard refresh error:",
            error
        );

    } finally {

        refreshInProgress = false;
    }
}


function startLiveMonitoring() {

    if (liveRefreshTimer) {
        clearInterval(liveRefreshTimer);
    }

    liveRefreshTimer =
        setInterval(
            refreshLiveSecurityData,
            5000
        );
}


function stopLiveMonitoring() {

    if (liveRefreshTimer) {

        clearInterval(
            liveRefreshTimer
        );

        liveRefreshTimer = null;
    }
} 

// =========================================================
// INITIALIZE DASHBOARD
// =========================================================

async function initializeDashboard() {

    await loadStatistics();

    await loadHistory();

    await loadThreatActivity();

    showSection("overview");

    startLiveMonitoring();
} 


// =========================================================
// START APPLICATION
// =========================================================

initializeDashboard(); 