const params = new URLSearchParams(
    window.location.search
);

const requestId = params.get("id");

const statusElement = document.getElementById(
    "checking-status"
);

const errorElement = document.getElementById(
    "checking-error"
);


function showWarning() {

    window.location.replace(

        chrome.runtime.getURL(

            `blocked.html?id=${encodeURIComponent(requestId)}`
        )
    );
}


async function checkDestination() {

    if (!requestId) {

        statusElement.textContent =
            "Invalid security request";

        return;
    }

    try {

        const response =
            await chrome.runtime.sendMessage({

                type: "CHECK_NAVIGATION",

                requestId
            });

        if (!response?.success) {

            throw new Error(
                response?.error ||
                "Security analysis failed"
            );
        }

        const result = response.data.result;

        if (result.decision === "ALLOW") {

            statusElement.textContent =
                "No threat detected. Continuing...";

            const continuation =
                await chrome.runtime.sendMessage({

                    type: "CONTINUE_NAVIGATION",

                    requestId
                });

            if (!continuation?.success) {

                throw new Error(
                    "Unable to continue navigation"
                );
            }

        } else {

            showWarning();
        }

    } catch (error) {

        statusElement.textContent =
            "Unable to verify destination";

        errorElement.textContent = error.message;

        document.querySelector(".spinner")?.remove();
    }
}


checkDestination();