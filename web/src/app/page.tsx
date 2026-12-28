"use client";

import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  DocumentLifecycleModal,
  type DocumentModalState,
} from "@/components/DocumentLifecycleModal";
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
  SessionTurnItem,
  WorkbenchTheme,
} from "@/lib/types";

export default function SentinelWorkbenchPage(): React.JSX.Element {
  // Ephemeral in-memory UI theme state (Daylight Porcelain default; zero web storage).
  const [theme, setTheme] = useState<WorkbenchTheme>("porcelain");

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
  const [lifecycleModal, setLifecycleModal] =
    useState<DocumentModalState | null>(null);

  // Grounded Q&A & per-persona in-memory multi-turn session thread state
  const [queryText, setQueryText] = useState<string>("");
  const [isSubmitting, setIsSubmitting] = useState<boolean>(false);
  const [useCache, setUseCache] = useState<boolean>(true);
  const [sessionEnabled, setSessionEnabled] = useState<boolean>(true);
  const [sessionMap, setSessionMap] = useState<
    Record<string, { id: string; turns: number }>
  >({});
  const [sessionThreads, setSessionThreads] = useState<
    Record<string, readonly SessionTurnItem[]>
  >({});
  const [focusedTurnMap, setFocusedTurnMap] = useState<
    Record<string, string | null>
  >({});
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
  const [overlayEnableNonce, setOverlayEnableNonce] = useState<number>(0);

  // Synchronize active theme onto <html data-theme="..."> without touching Web Storage.
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
  }, [theme]);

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

  const activeSessionTurns: readonly SessionTurnItem[] = useMemo(() => {
    return sessionThreads[activePersonaSessionKey] ?? [];
  }, [activePersonaSessionKey, sessionThreads]);

  const activeTurn: SessionTurnItem | null = useMemo(() => {
    if (activeSessionTurns.length === 0) {
      return null;
    }
    const desiredTurnId = focusedTurnMap[activePersonaSessionKey] ?? null;
    if (desiredTurnId !== null) {
      const matched = activeSessionTurns.find(
        (turn) => turn.turnId === desiredTurnId,
      );
      if (matched) {
        return matched;
      }
    }
    return activeSessionTurns[activeSessionTurns.length - 1] ?? null;
  }, [activePersonaSessionKey, activeSessionTurns, focusedTurnMap]);

  const answerResponse: AnswerResponse | null = activeTurn?.response ?? null;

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
    async (
      persona: DemoPersonaBootstrapItem,
      preserveSelection: boolean,
      options?: { silent?: boolean; signal?: AbortSignal },
    ) => {
      if (!options?.silent) {
        setDocumentsLoading(true);
      }
      setDocumentsError(null);
      try {
        const docs = await fetchAuthorizedDocuments(persona.access_token, {
          includeInProgress: true,
          signal: options?.signal,
        });
        if (options?.signal?.aborted) {
          return;
        }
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
                mimeType: updated.mime_type,
                status: updated.status,
                ingestionStage: updated.ingestion_stage ?? null,
                failureCode: updated.failure_code ?? null,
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
            mimeType: first.mime_type,
            status: first.status,
            ingestionStage: first.ingestion_stage ?? null,
            failureCode: first.failure_code ?? null,
          };
        });
      } catch (err: unknown) {
        if (options?.signal?.aborted) {
          return;
        }
        if (!options?.silent) {
          setDocuments([]);
        }
        if (err instanceof ApiClientError) {
          setDocumentsError(err.message);
        } else {
          setDocumentsError("Unable to fetch authorized documents.");
        }
      } finally {
        if (!options?.silent && !options?.signal?.aborted) {
          setDocumentsLoading(false);
        }
      }
    },
    [],
  );

  // Refresh authorized documents when active persona changes.
  useEffect(() => {
    if (!activePersona || bootstrapStatus !== "ready") {
      return;
    }
    const controller = new AbortController();
    void loadDocumentsForActivePersona(activePersona, false, {
      signal: controller.signal,
    });
    return () => controller.abort();
  }, [activePersona, bootstrapStatus, loadDocumentsForActivePersona]);

  // Poll every 1.5s while any authorized document is pending or processing.
  const hasInProgressDocuments = useMemo(
    () =>
      documents.some(
        (doc) => doc.status === "pending" || doc.status === "processing",
      ),
    [documents],
  );
  useEffect(() => {
    if (
      !activePersona ||
      bootstrapStatus !== "ready" ||
      !hasInProgressDocuments
    ) {
      return;
    }
    const controller = new AbortController();
    const timer = window.setInterval(() => {
      void loadDocumentsForActivePersona(activePersona, true, {
        silent: true,
        signal: controller.signal,
      });
    }, 1500);
    return () => {
      window.clearInterval(timer);
      controller.abort();
    };
  }, [
    activePersona,
    bootstrapStatus,
    hasInProgressDocuments,
    loadDocumentsForActivePersona,
  ]);

  const handleSelectPersona = (personaKey: string) => {
    if (personaKey === activePersona?.persona_key) {
      return;
    }
    setActivePersonaKey(personaKey);
    // Reset cross-persona UI view state so unredacted mode or active PDF overlays never bleed across views.
    setUnredacted(false);
    setAnswerError(null);
    setActiveCitationIndex(null);
    setCurrentPage(1);
    setAclStatusNote(null);
    setLifecycleModal(null);
  };

  const handleResetSession = () => {
    setSessionMap((prev) => ({
      ...prev,
      [activePersonaSessionKey]: { id: createSessionUuid(), turns: 0 },
    }));
    setSessionThreads((prev) => ({
      ...prev,
      [activePersonaSessionKey]: [],
    }));
    setFocusedTurnMap((prev) => ({
      ...prev,
      [activePersonaSessionKey]: null,
    }));
    setActiveCitationIndex(null);
    setAnswerError(null);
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
      setOverlayEnableNonce((n) => n + 1);
    },
    [documents],
  );

  const handleFocusTurn = useCallback(
    (turnId: string) => {
      const target = activeSessionTurns.find((t) => t.turnId === turnId);
      if (!target) {
        return;
      }
      setFocusedTurnMap((prev) => ({
        ...prev,
        [activePersonaSessionKey]: turnId,
      }));
      if (target.response.citations.length > 0) {
        const firstMapped = target.response.citation_map["1"];
        const firstIdx =
          firstMapped &&
          firstMapped.citation_index >= 1 &&
          firstMapped.citation_index <= target.response.citations.length
            ? firstMapped.citation_index - 1
            : 0;
        focusCitationOnViewer(
          target.response,
          firstIdx,
          firstMapped?.page_no ?? null,
        );
      } else {
        setActiveCitationIndex(null);
      }
    },
    [activePersonaSessionKey, activeSessionTurns, focusCitationOnViewer],
  );

  const handleSelectTurnCitation = useCallback(
    (
      turnId: string,
      citationIdx: number,
      explicitPageNo?: number | null,
    ) => {
      const target = activeSessionTurns.find((t) => t.turnId === turnId);
      if (!target) {
        return;
      }
      setFocusedTurnMap((prev) => ({
        ...prev,
        [activePersonaSessionKey]: turnId,
      }));
      focusCitationOnViewer(target.response, citationIdx, explicitPageNo);
    },
    [activePersonaSessionKey, activeSessionTurns, focusCitationOnViewer],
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

    const personaKey = activePersona.persona_key;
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

      const turnId = createSessionUuid();
      setSessionThreads((prev) => {
        const existing = sessionEnabled ? (prev[personaKey] ?? []) : [];
        const nextTurn: SessionTurnItem = {
          turnId,
          turnNumber: existing.length + 1,
          query: rawQuery,
          response,
        };
        return {
          ...prev,
          [personaKey]: [...existing, nextTurn],
        };
      });
      setFocusedTurnMap((prev) => ({
        ...prev,
        [personaKey]: turnId,
      }));
      setQueryText("");

      if (sessionEnabled && (response.session_id || effectiveSessionId)) {
        const resolvedId =
          response.session_id ?? effectiveSessionId ?? createSessionUuid();
        setSessionMap((prev) => ({
          ...prev,
          [personaKey]: {
            id: resolvedId,
            turns: (prev[personaKey]?.turns ?? activeSession.turns) + 1,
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
      mimeType: doc.mime_type,
      status: doc.status,
      ingestionStage: doc.ingestion_stage ?? null,
      failureCode: doc.failure_code ?? null,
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

  const sameTenantPersonas = useMemo(() => {
    if (!activePersona) {
      return [];
    }
    return personas.filter((p) => p.tenant_id === activePersona.tenant_id);
  }, [personas, activePersona]);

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
    <div className="sentinel-canvas flex min-h-screen flex-col">
      <TopSecurityBar
        theme={theme}
        onToggleTheme={setTheme}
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
        onOpenUploadModal={() => setLifecycleModal({ mode: "upload" })}
        onOpenShareModal={(doc) => setLifecycleModal({ mode: "share", doc })}
        onOpenDeleteModal={(doc) => setLifecycleModal({ mode: "delete", doc })}
        showSeedReminder={showSeedReminder}
      />

      {/* Spacious 2-Pane Executive Workbench (Tier 1 Glass Panes Only) */}
      <main className="mx-auto grid w-full max-w-[1720px] flex-1 grid-cols-1 gap-5 p-4 lg:grid-cols-12 lg:p-6">
        <div className="lg:col-span-6">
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
            sessionTurns={activeSessionTurns}
            focusedTurnId={activeTurn?.turnId ?? null}
            onFocusTurn={handleFocusTurn}
            onSelectTurnCitation={handleSelectTurnCitation}
            answerResponse={answerResponse}
            answerError={answerError}
            activeCitationIndex={activeCitationIndex}
            onSelectCitation={(idx, explicitPage) => {
              if (answerResponse) {
                focusCitationOnViewer(answerResponse, idx, explicitPage);
              }
            }}
          />
        </div>

        <div className="lg:col-span-6">
          <div className="lg:sticky lg:top-[78px]">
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
              overlayEnableNonce={overlayEnableNonce}
            />
          </div>
        </div>
      </main>

      <DocumentLifecycleModal
        modal={lifecycleModal}
        token={activePersona?.access_token ?? null}
        activePersona={activePersona}
        sameTenantPersonas={sameTenantPersonas}
        onClose={() => setLifecycleModal(null)}
        onUploaded={(created) => {
          setSelectedDocument({
            id: created.id,
            title: created.title,
            versionNum: null,
            pageCount: null,
            mimeType: created.mime_type,
            status: created.status,
            ingestionStage: created.ingestion_stage,
            failureCode: null,
          });
          if (activePersona) {
            void loadDocumentsForActivePersona(activePersona, true);
          }
        }}
        onDeleted={(result) => {
          if (selectedDocument?.id === result.document_id) {
            setSelectedDocument(null);
            setActiveCitationIndex(null);
          }
          if (activePersona) {
            void loadDocumentsForActivePersona(activePersona, true);
          }
        }}
        onSharesChanged={(documentId) => {
          setPdfRefreshNonce((n) => n + 1);
          if (bootstrapData?.revocable_document_id === documentId) {
            void loadBootstrap();
          }
          if (activePersona) {
            void loadDocumentsForActivePersona(activePersona, true);
          }
        }}
      />
    </div>
  );
}
