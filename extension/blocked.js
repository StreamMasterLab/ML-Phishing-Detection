const params = new URLSearchParams(
    window.location.search
);

const requestId = params.get("id");


function setText(id, value) {

    document.getElementById(id).textContent = value;
}


function displayWarning(data) {

    const result = data.result;

    if (!result) {

        setText(
            "warning-message",
            "Security information unavailable."
        );

        return;
    }

    setText("destination", data.hostname);


    if (result.decision === "BLOCK_CANDIDATE") {

        setText(
            "warning-title",
            "Known Threat Match"
        );

    } else if (result.decision === "WARN") {

        setText(
            "warning-title",
            result.evidence_type === "ml_only" ? "Uncertain ML Warning" : "Security Warning"
        );

    } else {

        setText(
            "warning-title",
            "Unable to Verify Website"
        );
    }


    setText("warning-message", result.message);


    setText(

        "risk-score",

        Number.isFinite(result.ml_score)

            ? `${(result.ml_score * 100).toFixed(2)}%`

            : "Unavailable"
    );


    setText(

        "threat-match",

        result.fresh_threat_match === true

            ? "Recently refreshed feed match"

            : result.known_threat === true

                ? "Stale threat match"

                : result.known_threat === false

                    ? "No match"

                    : "Unavailable"
    );


    setText(

        "analysis-time",

        Number.isFinite(result.total_latency_ms)

            ? `${result.total_latency_ms.toFixed(2)} ms`

            : "Unavailable"
    );


    SecurityPresentation.render(result, "warning-reasons");
}


async function loadWarning() {

    try {

        const response =
            await chrome.runtime.sendMessage({

                type: "GET_WARNING",

                requestId
            });

        if (!response?.success) {

            throw new Error(
                response?.error ||
                "Unable to retrieve security information"
            );
        }

        displayWarning(response.data);

    } catch (error) {

        setText("warning-message", error.message);
    }
}


document.getElementById("close-page")
    .addEventListener("click", async () => {

        const tab = await chrome.tabs.getCurrent();

        if (tab?.id !== undefined) {

            await chrome.tabs.remove(tab.id);
        }
    });


loadWarning();