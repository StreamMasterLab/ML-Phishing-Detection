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
            "Suspicious Website"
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


    const reasonsList = document.getElementById(
        "warning-reasons"
    );

    reasonsList.replaceChildren();


    for (const reason of result.reasons || []) {

        const item = document.createElement("li");

        if (reason.type === "machine_learning") {

            item.textContent =

                `${reason.description} ` +

                `(value: ${reason.value}) ` +

                `increased the model's class-1 score.`;

        } else if (
            reason.type === "threat_intelligence"
        ) {

            item.textContent =

                `${reason.description} ` +

                `Source: ${(reason.sources || []).join(", ")}`;

        } else {

            item.textContent =
                reason.description || "Security evidence";
        }

        reasonsList.appendChild(item);
    }


    if (!reasonsList.children.length) {

        const item = document.createElement("li");

        item.textContent =

            "No additional explanation is available. " +

            "Navigation has not been authorized.";

        reasonsList.appendChild(item);
    }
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