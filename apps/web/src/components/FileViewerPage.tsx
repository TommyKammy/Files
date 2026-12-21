'use client';

import { AlertTriangle, ArrowLeft, Download, Loader2 } from 'lucide-react';
import { useCallback, useEffect, useRef, useState } from 'react';
import { useRouter } from 'next/navigation';
import { ClassificationBadge } from '@/components/ClassificationBadge';
import { NobitaNoteEditor } from '@/components/NobitaNoteEditor';
import { SecurePreviewContent } from '@/components/SecurePreviewContent';
import { WopiEditorFrame } from '@/components/WopiEditorFrame';
import {
  ApiClientError,
  getFileViewerInfo,
  registerAuthPurgeHook,
} from '@/lib/files-api';
import { formatBytes } from '@/lib/formatters';
import { isNobitaNoteFile } from '@/lib/nobita';
import { useSecurePreview } from '@/lib/use-secure-preview';
import { isWopiEditableFile, type WopiEditorFile } from '@/lib/wopi';
import { canAccess } from '@/lib/capabilities';
import type { FileViewerInfo } from '@/types/files';

export function FileViewerPage({ fileId }: { fileId: string }) {
  const router = useRouter();
  const [info, setInfo] = useState<FileViewerInfo | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const loadGenRef = useRef(0);
  const recheckInFlightRef = useRef(false);
  const infoRef = useRef<FileViewerInfo | null>(null);
  infoRef.current = info;

  const closeViewer = useCallback(() => {
    const target = info?.file.folder_id
      ? `/workspace?folderId=${encodeURIComponent(info.file.folder_id)}`
      : '/workspace';
    if (typeof window !== 'undefined' && window.opener) {
      window.close();
    }
    router.push(target);
  }, [info?.file.folder_id, router]);

  useEffect(() => {
    return registerAuthPurgeHook(() => {
      loadGenRef.current += 1;
      setInfo(null);
      setLoading(false);
      setError('セッションが失効しました。再ログインしてください。');
      if (typeof document !== 'undefined') {
        document.title = 'Files';
      }
    });
  }, []);

  useEffect(() => {
    let cancelled = false;
    const gen = ++loadGenRef.current;
    setLoading(true);
    setError(null);
    getFileViewerInfo(fileId)
      .then((res) => {
        if (cancelled || gen !== loadGenRef.current) return;
        setInfo(res);
        document.title = `${res.file.name} — Files`;
      })
      .catch((err) => {
        if (cancelled || gen !== loadGenRef.current) return;
        setInfo(null);
        setError(
          err instanceof Error
            ? err.message
            : 'ファイル情報の取得に失敗しました'
        );
      })
      .finally(() => {
        if (!cancelled && gen === loadGenRef.current) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [fileId]);

  // Passive re-check on tab focus/visibility so revoked access clears viewer metadata.
  useEffect(() => {
    if (!info) return;
    let cancelled = false;
    const recheck = () => {
      if (
        cancelled ||
        !infoRef.current ||
        recheckInFlightRef.current ||
        document.visibilityState === 'hidden'
      ) {
        return;
      }
      const gen = loadGenRef.current;
      recheckInFlightRef.current = true;
      getFileViewerInfo(fileId)
        .then((res) => {
          if (cancelled || gen !== loadGenRef.current) return;
          if (!canAccess({ capabilities: res.capabilities, effectiveRole: res.effectiveRole }, 'item.preview')) {
            setInfo(null);
            setError('このファイルを開く権限が失効しました。');
            document.title = 'Files';
            return;
          }
          const current = infoRef.current;
          const nextCaps = [...(res.capabilities ?? [])].sort().join(',');
          const curCaps = current ? [...(current.capabilities ?? [])].sort().join(',') : '';
          const accessChanged =
            !current ||
            current.effectiveRole !== res.effectiveRole ||
            current.canDownload !== res.canDownload ||
            current.file.classification !== res.file.classification ||
            curCaps !== nextCaps;
          if (!isNobitaNoteFile(res.file) || accessChanged) {
            setInfo(res);
          }
        })
        .catch((err) => {
          if (cancelled || gen !== loadGenRef.current) return;
          if (
            err instanceof ApiClientError &&
            (err.status === 401 || err.status === 403 || err.status === 404)
          ) {
            setInfo(null);
            setError(
              err.status === 404
                ? 'このファイルは削除または移動されました。'
                : 'このファイルを開く権限が失効しました。'
            );
            document.title = 'Files';
          }
        })
        .finally(() => {
          recheckInFlightRef.current = false;
        });
    };
    window.addEventListener('focus', recheck);
    document.addEventListener('visibilitychange', recheck);
    return () => {
      cancelled = true;
      window.removeEventListener('focus', recheck);
      document.removeEventListener('visibilitychange', recheck);
    };
  }, [fileId, info]);

  if (loading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#efeff1] text-sm text-slate-500">
        <Loader2 className="mr-2 h-4 w-4 animate-spin text-blue-600" />
        ファイルを読み込み中...
      </div>
    );
  }

  if (error || !info) {
    return (
      <div className="flex min-h-screen flex-col items-center justify-center gap-4 bg-[#efeff1] p-6 text-center">
        <AlertTriangle className="h-9 w-9 text-amber-500" />
        <div>
          <h1 className="text-base font-semibold text-slate-900">
            ファイルを開けませんでした
          </h1>
          <p className="mt-1 max-w-md text-xs text-slate-600">
            {error ?? 'ファイルが見つかりません'}
          </p>
        </div>
        <button
          type="button"
          onClick={closeViewer}
          className="inline-flex items-center gap-2 rounded-lg bg-slate-900 px-4 py-2 text-xs font-semibold text-white hover:bg-slate-700"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          ワークスペースへ戻る
        </button>
      </div>
    );
  }

  const access = {
    capabilities: info.capabilities,
    effectiveRole: info.effectiveRole,
  };
  if (!canAccess(access, 'item.preview')) {
    return (
      <div className="flex min-h-screen flex-col items-center justify-center gap-4 bg-[#efeff1] p-6 text-center">
        <AlertTriangle className="h-9 w-9 text-amber-500" />
        <div>
          <h1 className="text-base font-semibold text-slate-900">
            このファイルを開く権限がありません
          </h1>
          <p className="mt-1 max-w-md text-xs text-slate-600">
            現在のロールではプレビュー・ダウンロードを利用できません。Uploader
            は新規アップロード専用です。
          </p>
        </div>
        <button
          type="button"
          onClick={closeViewer}
          className="inline-flex items-center gap-2 rounded-lg bg-slate-900 px-4 py-2 text-xs font-semibold text-white hover:bg-slate-700"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          ワークスペースへ戻る
        </button>
      </div>
    );
  }

  const viewerFile: WopiEditorFile = {
    id: info.file.id,
    name: info.file.name,
    extension: info.file.extension,
  };

  if (isNobitaNoteFile(info.file)) {
    const noteAccessKey = `${info.file.id}:${info.effectiveRole}:${info.canDownload ? 1 : 0}:${info.file.classification}:${[...(info.capabilities ?? [])].sort().join(',')}`;
    return (
      <NobitaNoteEditor
        key={noteAccessKey}
        fileId={info.file.id}
        fileInfo={info}
        onClose={closeViewer}
      />
    );
  }

  if (isWopiEditableFile(viewerFile)) {
    return (
      <div className="h-screen w-screen overflow-hidden bg-white">
        <WopiEditorFrame file={viewerFile} onClose={closeViewer} />
      </div>
    );
  }

  return (
    <SecurePreviewPage
      info={info}
      onClose={closeViewer}
    />
  );
}

function SecurePreviewPage({
  info,
  onClose,
}: {
  info: FileViewerInfo;
  onClose: () => void;
}) {
  const file = info.file;
  const previewFile = {
    id: file.id,
    folderId: file.folder_id,
    name: file.name,
    mimeType: file.mime_type,
    sizeBytes: file.size_bytes,
    classification: file.classification,
  };
  const {
    loading,
    error,
    signedUrl,
    requireWatermark,
    watermarkText,
    textContent,
    truncatedNotice,
    previewKind,
    canvasRef,
    pdfPage,
    setPdfPage,
    pdfNumPages,
    pdfZoom,
    setPdfZoom,
    pdfRotation,
    setPdfRotation,
    downloading,
    handleDownloadClick,
  } = useSecurePreview({
    file: previewFile,
    canDownload: info.canDownload,
    onClose,
  });

  return (
    <div className="flex h-screen w-screen flex-col overflow-hidden bg-slate-100">
      <header className="flex h-14 shrink-0 items-center justify-between gap-4 border-b border-slate-200 bg-white px-4">
        <div className="flex min-w-0 items-center gap-3">
          <button
            type="button"
            onClick={onClose}
            aria-label="ワークスペースへ戻る"
            className="flex h-8 w-8 items-center justify-center rounded-lg text-slate-500 hover:bg-slate-100 hover:text-slate-900"
          >
            <ArrowLeft className="h-4 w-4" />
          </button>
          <h1 className="truncate text-sm font-semibold text-slate-900">
            {file.name}
          </h1>
          <ClassificationBadge classification={file.classification} compact />
          <span className="text-xs text-slate-500">
            {formatBytes(file.size_bytes)}
          </span>
        </div>
        <div className="flex items-center gap-2">
          {info.canDownload && (
            <button
              type="button"
              onClick={handleDownloadClick}
              disabled={downloading}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
            >
              <Download className="h-3.5 w-3.5" />
              {downloading ? '準備中...' : 'ダウンロード'}
            </button>
          )}
        </div>
      </header>
      <SecurePreviewContent
        loading={loading}
        error={error}
        previewKind={previewKind}
        requireWatermark={requireWatermark}
        watermarkText={watermarkText}
        pdfPage={pdfPage}
        pdfNumPages={pdfNumPages}
        setPdfPage={setPdfPage}
        pdfZoom={pdfZoom}
        setPdfZoom={setPdfZoom}
        pdfRotation={pdfRotation}
        setPdfRotation={setPdfRotation}
        canvasRef={canvasRef}
        signedUrl={signedUrl}
        file={previewFile}
        truncatedNotice={truncatedNotice}
        textContent={textContent}
        canDownload={info.canDownload}
        onDownload={handleDownloadClick}
      />
    </div>
  );
}
