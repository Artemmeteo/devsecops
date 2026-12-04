export const Raw = ({ text }) => <p dangerouslySetInnerHTML={{ __html: text }} />;
export const Escaped = ({ text }) => <p>{text}</p>;
