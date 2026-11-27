import { TagSearch } from '../components/TagSearch.tsx';

const STEPS = [
  {
    title: 'Signed at every checkpoint',
    body: 'Each scan is signed with the Ed25519 key of a registered checkpoint device. The key never leaves that device.',
  },
  {
    title: 'Chained to the scan before it',
    body: 'Every entry carries the SHA-256 hash of the previous one, back to an anchor derived from the item itself. Change one entry and every later link breaks.',
  },
  {
    title: 'Checked here, by you',
    body: 'Your browser recomputes every hash and checks every signature. The server’s own verdict is never taken on trust.',
  },
];

export function VerifyHomePage() {
  return (
    <div className="page home">
      <section className="hero">
        <p className="eyebrow">Public custody verifier</p>
        <h1 className="hero__title">
          See where an item has been, <span className="hero__accent">and prove it.</span>
        </h1>
        <p className="hero__lede">
          Enter the tag printed on the item, or scan its QR code. You’ll get its full custody
          record, checked in this browser.
        </p>
        <div className="hero__search">
          <TagSearch size="lg" autoFocus />
        </div>
      </section>

      <section className="how" aria-labelledby="how-title">
        <h2 className="how__title" id="how-title">
          How a record is checked
        </h2>
        <ol className="how__steps">
          {STEPS.map((step, i) => (
            <li key={step.title} className="how__step">
              <span className="how__index mono">{String(i + 1).padStart(2, '0')}</span>
              <h3 className="how__step-title">{step.title}</h3>
              <p className="how__step-body">{step.body}</p>
            </li>
          ))}
        </ol>
      </section>
    </div>
  );
}
