import { useEffect, useRef, useState } from 'react';
import { parseTagInput } from '../lib/tag.ts';
import { Dialog } from './Dialog.tsx';
import { Icon } from './Icon.tsx';
import { Spinner } from './States.tsx';

type Detect = (video: HTMLVideoElement) => Promise<string | null>;

interface BarcodeDetectorLike {
  detect(source: HTMLVideoElement): Promise<{ rawValue: string }[]>;
}
interface BarcodeDetectorClass {
  new (options: { formats: string[] }): BarcodeDetectorLike;
  getSupportedFormats(): Promise<string[]>;
}

/** Native BarcodeDetector where the browser has one; jsQR (loaded on demand) elsewhere. */
async function createDetector(): Promise<Detect> {
  const Native = (globalThis as { BarcodeDetector?: BarcodeDetectorClass }).BarcodeDetector;
  if (Native) {
    try {
      if ((await Native.getSupportedFormats()).includes('qr_code')) {
        const detector = new Native({ formats: ['qr_code'] });
        return async (video) => (await detector.detect(video))[0]?.rawValue ?? null;
      }
    } catch {
      // Fall through to jsQR.
    }
  }
  const { default: jsQR } = await import('jsqr');
  const canvas = document.createElement('canvas');
  const context = canvas.getContext('2d', { willReadFrequently: true });
  return async (video) => {
    if (!context || !video.videoWidth || !video.videoHeight) return null;
    const scale = Math.min(1, 720 / Math.max(video.videoWidth, video.videoHeight));
    const width = Math.round(video.videoWidth * scale);
    const height = Math.round(video.videoHeight * scale);
    canvas.width = width;
    canvas.height = height;
    context.drawImage(video, 0, 0, width, height);
    const { data } = context.getImageData(0, 0, width, height);
    return jsQR(data, width, height, { inversionAttempts: 'attemptBoth' })?.data ?? null;
  };
}

function cameraProblem(error: unknown): string {
  const name = error instanceof DOMException ? error.name : '';
  if (name === 'NotAllowedError' || name === 'SecurityError') {
    return window.isSecureContext
      ? 'Camera access is blocked. Allow it in your browser’s site settings, or type the tag below.'
      : 'The camera needs a secure connection (HTTPS). Type the tag below instead.';
  }
  if (name === 'NotFoundError' || name === 'OverconstrainedError') {
    return 'No camera was found on this device. Type the tag below instead.';
  }
  if (name === 'NotReadableError') {
    return 'The camera is busy in another app. Close it and try again, or type the tag below.';
  }
  return 'The camera couldn’t start. Type the tag below instead.';
}

function Viewfinder({ onResult }: { onResult: (tag: string) => void }) {
  const videoRef = useRef<HTMLVideoElement>(null);
  const [phase, setPhase] = useState<'starting' | 'scanning' | { problem: string }>('starting');
  const [hint, setHint] = useState<string | null>(null);
  const onResultRef = useRef(onResult);
  useEffect(() => {
    onResultRef.current = onResult;
  });

  useEffect(() => {
    let stopped = false;
    let stream: MediaStream | null = null;
    let timer = 0;

    const start = async () => {
      if (!navigator.mediaDevices?.getUserMedia) {
        setPhase({ problem: cameraProblem(new DOMException('', 'SecurityError')) });
        return;
      }
      try {
        stream = await navigator.mediaDevices.getUserMedia({
          video: { facingMode: { ideal: 'environment' } },
          audio: false,
        });
      } catch (error) {
        if (!stopped) setPhase({ problem: cameraProblem(error) });
        return;
      }
      const video = videoRef.current;
      if (stopped || !video) {
        // Closed while the permission prompt was open: release the camera now.
        stream.getTracks().forEach((track) => track.stop());
        return;
      }
      video.srcObject = stream;
      await video.play().catch(() => undefined);
      const detect = await createDetector();
      if (stopped) return;
      setPhase('scanning');

      const tick = async () => {
        if (stopped) return;
        const text = video.readyState >= 2 ? await detect(video).catch(() => null) : null;
        if (stopped) return;
        if (text !== null) {
          const tag = parseTagInput(text);
          if (tag) {
            stopped = true;
            onResultRef.current(tag);
            return;
          }
          setHint('That QR code isn’t a SecureChain tag.');
        }
        timer = window.setTimeout(tick, 160);
      };
      void tick();
    };
    void start();

    return () => {
      stopped = true;
      window.clearTimeout(timer);
      stream?.getTracks().forEach((track) => track.stop());
    };
  }, []);

  if (typeof phase === 'object') {
    return (
      <div className="viewfinder viewfinder--off" role="alert">
        <Icon name="camera" size={28} />
        <p>{phase.problem}</p>
      </div>
    );
  }
  return (
    <div className="viewfinder">
      <video ref={videoRef} className="viewfinder__video" playsInline muted />
      <div className="viewfinder__frame" aria-hidden="true">
        <span />
        <span />
        <span />
        <span />
      </div>
      <div className="viewfinder__status" aria-live="polite">
        {phase === 'starting' ? (
          <Spinner label="Starting camera…" />
        ) : (
          (hint ?? 'Point the camera at the tag’s QR code')
        )}
      </div>
    </div>
  );
}

/** Camera QR scanning, with typing the tag as the fallback. */
export function QrScannerDialog({
  open,
  onClose,
  onResult,
}: {
  open: boolean;
  onClose: () => void;
  onResult: (tag: string) => void;
}) {
  const [manual, setManual] = useState('');
  const [manualError, setManualError] = useState<string | null>(null);

  return (
    <Dialog open={open} onClose={onClose} title="Scan a tag" size="sm">
      <Viewfinder onResult={onResult} />
      <form
        className="scanner-manual"
        noValidate
        onSubmit={(event) => {
          event.preventDefault();
          // React events bubble through portals; keep this submit from reaching a parent form.
          event.stopPropagation();
          const tag = parseTagInput(manual);
          if (!tag) {
            setManualError('That doesn’t look like a tag ID.');
            return;
          }
          setManual('');
          setManualError(null);
          onResult(tag);
        }}
      >
        <label className="field__label" htmlFor="scanner-manual-tag">
          Or type the tag
        </label>
        <div className="input-row">
          <input
            id="scanner-manual-tag"
            className="input input--mono"
            value={manual}
            onChange={(e) => setManual(e.target.value)}
            placeholder="TAG-0001"
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            aria-invalid={manualError ? true : undefined}
          />
          <button type="submit" className="button">
            Use tag
          </button>
        </div>
        {manualError && <p className="field__error">{manualError}</p>}
      </form>
    </Dialog>
  );
}
