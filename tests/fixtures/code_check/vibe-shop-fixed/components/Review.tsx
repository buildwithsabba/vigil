'use client';
import DOMPurify from 'dompurify';
export function Review({ review }: { review: { author: string; body: string } }) {
  return (
    <article>
      <h4>{review.author}</h4>
      <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(review.body) }} />
    </article>
  );
}
