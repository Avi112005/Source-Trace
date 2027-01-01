import { redirect } from "next/navigation";

// The upload page is now called Documents; keep the old address working.
export default function UploadPage() {
  redirect("/documents");
}
