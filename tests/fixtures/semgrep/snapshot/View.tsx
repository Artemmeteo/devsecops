export const Raw = (text: string) => <p dangerouslySetInnerHTML={{ __html: text }} />;
export const Escaped = (text: string) => <p>{text}</p>;
