import { useState } from 'react';
import { useNavigate } from 'react-router';
import { readTag, verifyPath } from '../lib/tag.ts';
import { Icon } from './Icon.tsx';
import { TagField } from './TagField.tsx';

/** Tag input + camera + Verify button; goes to the item's public record. */
export function TagSearch({
  initial = '',
  size = 'md',
  autoFocus = false,
  label = 'Tag ID',
}: {
  initial?: string;
  size?: 'md' | 'lg';
  autoFocus?: boolean;
  label?: string;
}) {
  const navigate = useNavigate();
  const [value, setValue] = useState(initial);
  const [error, setError] = useState<string | null>(null);
  const go = (tag: string) => navigate(verifyPath(tag));

  return (
    <form
      className="tag-search"
      role="search"
      noValidate
      onSubmit={(event) => {
        event.preventDefault();
        const [tag, problem] = readTag(value);
        setError(problem);
        if (tag) go(tag);
      }}
    >
      <TagField
        label={label}
        value={value}
        onChange={(v) => {
          setValue(v);
          if (error) setError(null);
        }}
        onScanned={(tag) => {
          setValue(tag);
          setError(null);
          go(tag);
        }}
        error={error}
        size={size}
        autoFocus={autoFocus}
      >
        <button type="submit" className="button button--primary tag-search__submit">
          Verify
          <Icon name="chevron" />
        </button>
      </TagField>
    </form>
  );
}
