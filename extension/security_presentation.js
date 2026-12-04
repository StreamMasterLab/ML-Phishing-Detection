"use strict";

const SecurityPresentation = (() => {
    const labels = {
        fresh_threat_intelligence: "Fresh threat-feed match",
        stale_threat_intelligence: "Stale threat-feed match",
        ml_and_context: "ML and contextual indicators",
        context_only: "Contextual indicators only",
        ml_only: "Uncorroborated ML prediction",
        no_warning_evidence: "No warning evidence"
    };
    function describe(result) {
        return labels[result.evidence_type] || "Evidence unavailable";
    }
    function model(result) {
        return result.model_version && Number.isInteger(result.feature_count)
            ? `V${result.model_version} / ${result.feature_count} features`
            : "Unavailable";
    }
    function render(result, listId) {
        document.getElementById("evidence-type").textContent = describe(result);
        document.getElementById("active-model").textContent = model(result);
        const list = document.getElementById(listId);
        list.replaceChildren();
        function add(text) {
            const item = document.createElement("li");
            item.textContent = text;
            list.appendChild(item);
        }
        const context = result.contextual_security;
        if (Array.isArray(context?.security_signals)) {
            for (const signal of context.security_signals) {
                if (signal?.description) add(`[Context: ${signal.severity}] ${signal.description}`);
            }
        }
        if (Array.isArray(result.reasons)) {
            for (const reason of result.reasons) {
                if (typeof reason === "string") { add(reason); continue; }
                if (!reason || typeof reason !== "object") continue;
                if (context?.security_signals?.some?.(s => s.code && s.code === reason.code)) continue;
                const description = reason.description || reason.feature || "Security indicator";
                if (Number.isFinite(reason.contribution)) {
                    add(`[ML] ${description} (SHAP contribution to class-1 score: ${reason.contribution.toFixed(4)})`);
                } else {
                    add(`[${reason.type || "Evidence"}] ${description}`);
                }
            }
        }
        if (Array.isArray(context?.contextual_observations)) {
            for (const observation of context.contextual_observations) {
                if (observation?.description) add(`[Observation, not proof of phishing] ${observation.description}`);
            }
        }
        if (result.evidence_type === "ml_only") add("ML alone does not establish phishing. Existing navigation restrictions remain in effect where applicable.");
        if (result.label_mapping_verified === false) add("Model label mapping has not been independently verified.");
        if (!list.children.length) add("No additional explanation available.");
    }
    return { describe, model, render };
})();
