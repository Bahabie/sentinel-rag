"use client";

import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  PdfGroundingViewer,
  type NumberedCitation,
  type SelectedDocumentTarget,
} from "@/components/PdfGroundingViewer";
import { QueryAndCorpusPane } from "@/components/QueryAndCorpusPane";
import { TopSecurityBar } from "@/components/TopSecurityBar";
import {
  ApiClientError,
  createSessionUuid,
  fetchAuthorizedDocuments,
  fetchDemoBootstrap,
  submitAnswer,
  toggleDemoAcl,
} from "@/lib/api";
import type {
  AnswerResponse,
  DemoBootstrapResponse,
  DemoPersonaBootstrapItem,
  DocumentRead,
} from "@/lib/types";

export default function SentinelWorkbenchPage(): React.JSX.Element {
  // All demo JWTs reside strictly in ephemeral React memory.
  const [bootstrapStatus, setBootstrapStatus] = useState<
    "loading" | "ready" | "error"
  >("loading");
  const [bootstrapError, setBootstrapError] = useState<string | null>(null);
  const [bootstrapData, setBootstrapData] =
    useState<DemoBootstrapResponse | null>(null);
  const [activePersonaKey, setActivePersonaKey] = useState<string | null>(null);

  // Live OpenFGA revocable viewer state
  const [partnerViewerGranted, setPartnerViewerGranted] =
    useState<boolean>(true);
  const [aclToggling, setAclToggling] = useState<boolean>(false);
  const [aclStatusNote, setAclStatusNote] = useState<string | null>(null);

  // Authorized corpus state for the active persona
  const [documents, setDocuments] = useState<readonly DocumentRead[]>([]);
  const [documentsLoading, setDocumentsLoading] = useState<boolean>(false);
  const [documentsError, setDocumentsError] = useState<string | null>(null);

  // Grounded Q&A & per-persona Redis session memory state
  const [queryText, setQueryText] = useState<string>("");
  const [isSubmitting, setIsSubmitting] = useState<boolean>(false);
  const [useCache, setUseCache] = useState<boolean>(true);
  const [sessionEnabled, setSessionEnabled] = useState<boolean>(true);
  const [sessionMap, setSessionMap] = useState<
    Record<string, { id: string; turns: number }>
  >({});
  const [answerResponse, setAnswerResponse] = useState<AnswerResponse | null>(
    null,
  );
  const [answerError, setAnswerError] = useState<string | null>(null);
  const [activeCitationIndex, setActiveCitationIndex] = useState<number | null>(
    null,
  );

  // Right-pane PDF visual grounding state
  const [selectedDocument, setSelectedDocument] =
    useState<SelectedDocumentTarget | null>(null);
  const [currentPage, setCurrentPage] = useState<number>(1);
  const [unredacted, setUnredacted] = useState<boolean>(false);
  const [pdfRefreshNonce, setPdfRefreshNonce] = useState<number>(0);

  const personas = useMemo(
    () => bootstrapData?.personas ?? [],
    [bootstrapData],
  );

  const activePersona: DemoPersonaBootstrapItem | null = useMemo(() => {
    if (personas.length === 0) {
      return null;
    }
    const matched = personas.find((p) => p.persona_key === activePersonaKey);
    return matched ?? personas[0] ?? null;
  }, [personas, activePersonaKey]);

  const falconAdminPersona: DemoPersonaBootstrapItem | null = useMemo(() => {
    return (
      personas.find(
        (p) =>
          p.tenant_name === "PROJECT-FALCON" && p.roles.includes("admin"),
      ) ?? null
    );
  }, [personas]);

  const activePersonaSessionKey = activePersona?.persona_key ?? "default";

  // Deterministic empty SSR fallback so server and initial client render match 100%.
  const activeSession = useMemo(() => {
    return sessionMap[activePersonaSessionKey] ?? { id: "", turns: 0 };
  }, [activePersonaSessionKey, sessionMap]);

  // Populate CSPRNG session UUID strictly on the client after mount / persona switch.
  useEffect(() => {
    setSessionMap((prev) => {
      if (prev[activePersonaSessionKey]?.id) {
        return prev;
      }
      return {
        ...prev,
        [activePersonaSessionKey]: { id: createSessionUuid(), turns: 0 },
      };
    });
  }, [activePersonaSessionKey]);

  const loadBootstrap = useCallback(async () => {
    setBootstrapStatus("loading");
    setBootstrapError(null);
    try {
      const data = await fetchDemoBootstrap();
      setBootstrapData(data);
      setPartnerViewerGranted(data.partner_viewer_granted);
      setActivePersonaKey((prev) => {
        if (prev && data.personas.some((p) => p.persona_key === prev)) {
          return prev;
        }
        return data.personas[0]?.persona_key ?? null;
      });
      setBootstrapStatus("ready");
    } catch (err: unknown) {
      setBootstrapStatus("error");
      if (err instanceof ApiClientError) {
        setBootstrapError(err.message);
      } else {
        setBootstrapError("Failed to initialize local demo bootstrap.");
      }
    }
  }, []);

  useEffect(() => {
    void loadBootstrap();
  }, [loadBootstrap]);

  const loadDocumentsForActivePersona = useCallback(
    async (persona: DemoPersonaBootstrapItem, preserveSelection: boolean) => {
      setDocumentsLoading(true);
      setDocumentsError(null);
      try {
        const docs = await fetchAuthorizedDocuments(persona.access_token);
        setDocuments(docs);
        setSelectedDocument((prev) => {
          if (preserveSelection && prev) {
            const updated = docs.find((d) => d.id === prev.id);
            if (updated) {
              return {
                id: updated.id,
                title: updated.title,
                versionNum: updated.active_version_num,
                pageCount: updated.page_count,
              };
            }
            return prev;
          }
          const first = docs[0];
          if (!first) {
            return null;
          }
          return {
            id: first.id,
            title: first.title,
            versionNum: first.active_version_num,
            pageCount: first.page_count,
          };
        });
      } catch (err: unknown) {
        setDocuments([]);
        if (err instanceof ApiClientError) {
          setDocumentsError(err.message);
        } else {
          setDocumentsError("Unable to fetch authorized documents.");
        }
      } finally {
        setDocumentsLoading(false);
      }
    },
    [],
  );

  // Refresh authorized documents when active persona changes.
  useEffect(() => {
    if (!activePersona || bootstrapStatus !== "ready") {
      return;
    }
    void loadDocumentsForActivePersona(activePersona, false);
  }, [activePersona, bootstrapStatus, loadDocumentsForActivePersona]);

  const handleSelectPersona = (personaKey: string) => {
    if (personaKey === activePersona?.persona_key) {
      return;
    }
    setActivePersonaKey(personaKey);
    // Reset cross-persona UI state so unredacted mode or prior tenant answers never bleed across views.
    setUnredacted(false);
    setAnswerResponse(null);
    setAnswerError(null);
    setActiveCitationIndex(null);
    setCurrentPage(1);
    setAclStatusNote(null);
  };

  const handleResetSession = () => {
    setSessionMap((prev) => ({
      ...prev,
      [activePersonaSessionKey]: { id: createSessionUuid(), turns: 0 },
    }));
  };

  const handleTogglePartnerAcl = async () => {
    if (!bootstrapData || !falconAdminPersona) {
      return;
    }
    const desiredGrant = !partnerViewerGranted;
    setAclToggling(true);
    setAclStatusNote(null);
    try {
      const result = await toggleDemoAcl(falconAdminPersona.access_token, {
        document_id: bootstrapData.revocable_document_id,
        target_user_id: bootstrapData.revocable_target_user_id,
        grant: desiredGrant,
      });
      setPartnerViewerGranted(result.granted);
      setAclStatusNote(
        result.granted ? "0-ms grant applied" : "0-ms revocation applied",
      );

      if (activePersona) {
        await loadDocumentsForActivePersona(activePersona, true);
      }
      // Force live OpenFGA re-check on any open PDF page in the right viewer.
      setPdfRefreshNonce((n) => n + 1);
    } catch (err: unknown) {
      if (err instanceof ApiClientError) {
        setAclStatusNote(`ACL Error: ${err.message}`);
      } else {
        setAclStatusNote("ACL toggle failed.");
      }
    } finally {
      setAclToggling(false);
    }
  };

  const focusCitationOnViewer = useCallback(
    (
      response: AnswerResponse,
      citationIdx: number,
      explicitPageNo?: number | null,
    ) => {
      const cit = response.citations[citationIdx];
      if (!cit) {
        return;
      }
      setActiveCitationIndex(citationIdx);
      const matchedDoc = documents.find((d) => d.id === cit.document_id);
      setSelectedDocument({
        id: cit.document_id,
        title: cit.document_title,
        versionNum: cit.version_num,
        pageCount: matchedDoc?.page_count ?? null,
      });
      const targetPage =
        explicitPageNo ?? cit.page_no ?? cit.bboxes[0]?.page_no ?? 1;
      setCurrentPage(Math.max(1, targetPage));
    },
    [documents],
  );

  const handleSubmitQuery = async (overrideQuery?: string) => {
    if (!activePersona) {
      return;
    }
    const rawQuery = (overrideQuery ?? queryText).trim();
    if (!rawQuery) {
      return;
    }

    setIsSubmitting(true);
    setAnswerError(null);

    const effectiveSessionId = sessionEnabled
      ? activeSession.id || createSessionUuid()
      : null;

    try {
      const response = await submitAnswer(activePersona.access_token, {
        query: rawQuery,
        top_k: 20,
        rerank_top_n: 5,
        use_cache: useCache,
        session_id: effectiveSessionId,
      });
      setAnswerResponse(response);

      if (sessionEnabled && (response.session_id || effectiveSessionId)) {
        const resolvedId =
          response.session_id ?? effectiveSessionId ?? createSessionUuid();
        setSessionMap((prev) => ({
          ...prev,
          [activePersona.persona_key]: {
            id: resolvedId,
            turns:
              (prev[activePersona.persona_key]?.turns ?? activeSession.turns) +
              1,
          },
        }));
      }

      if (response.citations.length > 0) {
        const firstMapped = response.citation_map["1"];
        const firstIdx =
          firstMapped &&
          firstMapped.citation_index >= 1 &&
          firstMapped.citation_index <= response.citations.length
            ? firstMapped.citation_index - 1
            : 0;
        focusCitationOnViewer(response, firstIdx, firstMapped?.page_no ?? null);
      } else {
        setActiveCitationIndex(null);
      }
    } catch (err: unknown) {
      if (err instanceof ApiClientError) {
        setAnswerError(err.message);
      } else {
        setAnswerError("Unexpected error while executing grounded answer.");
      }
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleInspectDocument = (doc: DocumentRead) => {
    setSelectedDocument({
      id: doc.id,
      title: doc.title,
      versionNum: doc.active_version_num,
      pageCount: doc.page_count,
    });
    setCurrentPage(1);
    if (answerResponse) {
      const matchingCitationIdx = answerResponse.citations.findIndex(
        (c) => c.document_id === doc.id,
      );
      setActiveCitationIndex(
        matchingCitationIdx !== -1 ? matchingCitationIdx : null,
      );
    }
  };

  const activeCitation =
    answerResponse &&
    activeCitationIndex !== null &&
    answerResponse.citations[activeCitationIndex]
      ? (answerResponse.citations[activeCitationIndex] ?? null)
      : null;

  const documentCitations: readonly NumberedCitation[] = useMemo(() => {
    if (!answerResponse || !selectedDocument) {
      return [];
    }
    const items: NumberedCitation[] = [];
    answerResponse.citations.forEach((citation, idx) => {
      if (citation.document_id === selectedDocument.id) {
        items.push({ citation, number: idx + 1 });
      }
    });
    return items;
  }, [answerResponse, selectedDocument]);

  const showSeedReminder =
    bootstrapStatus === "ready" &&
    !documentsLoading &&
    !documentsError &&
    activePersona?.persona_key === "falcon_admin_alice" &&
    documents.length === 0;

  return (
    <div className="flex min-h-screen flex-col bg-[#090d16]">
      <TopSecurityBar
        bootstrapStatus={bootstrapStatus}
        bootstrapError={bootstrapError}
        personas={personas}
        activePersona={activePersona}
        onSelectPersona={handleSelectPersona}
        onRefreshBootstrap={() => {
          void loadBootstrap();
        }}
        partnerViewerGranted={partnerViewerGranted}
        revocableTargetUserId={
          bootstrapData?.revocable_target_user_id ??
          "alex.mercer@partner.example"
        }
        canToggleAcl={falconAdminPersona !== null}
        aclToggling={aclToggling}
        aclStatusNote={aclStatusNote}
        onTogglePartnerAcl={() => {
          void handleTogglePartnerAcl();
        }}
        showSeedReminder={showSeedReminder}
      />

      {/* Responsive 2-Pane Security Workbench */}
      <main className="mx-auto grid w-full max-w-[1720px] flex-1 grid-cols-1 gap-4 p-4 lg:grid-cols-12">
        <div className="lg:col-span-6 xl:col-span-6">
          <QueryAndCorpusPane
            activePersona={activePersona}
            queryText={queryText}
            onQueryTextChange={setQueryText}
            onSubmitQuery={(override) => {
              void handleSubmitQuery(override);
            }}
            isSubmitting={isSubmitting}
            sessionEnabled={sessionEnabled}
            onToggleSessionEnabled={setSessionEnabled}
            sessionId={activeSession.id}
            sessionTurnCount={activeSession.turns}
            onResetSession={handleResetSession}
            useCache={useCache}
            onToggleUseCache={setUseCache}
            answerResponse={answerResponse}
            answerError={answerError}
            activeCitationIndex={activeCitationIndex}
            onSelectCitation={(idx, explicitPage) => {
              if (answerResponse) {
                focusCitationOnViewer(answerResponse, idx, explicitPage);
              }
            }}
            documents={documents}
            documentsLoading={documentsLoading}
            documentsError={documentsError}
            onRefreshDocuments={() => {
              if (activePersona) {
                void loadDocumentsForActivePersona(activePersona, true);
              }
            }}
            selectedDocumentId={selectedDocument?.id ?? null}
            onInspectDocument={handleInspectDocument}
          />
        </div>

        <div className="lg:col-span-6 xl:col-span-6">
          <div className="lg:sticky lg:top-4">
            <PdfGroundingViewer
              token={activePersona?.access_token ?? null}
              activePersona={activePersona}
              selectedDocument={selectedDocument}
              currentPage={currentPage}
              onPageChange={setCurrentPage}
              activeCitation={activeCitation}
              activeCitationNumber={
                activeCitationIndex !== null ? activeCitationIndex + 1 : null
              }
              documentCitations={documentCitations}
              unredacted={unredacted}
              onToggleUnredacted={setUnredacted}
              refreshNonce={pdfRefreshNonce}
            />
          </div>
        </div>
      </main>
    </div>
  );
}
