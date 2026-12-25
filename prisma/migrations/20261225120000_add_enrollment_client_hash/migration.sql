-- AlterTable
ALTER TABLE "DeviceEnrollment" ADD COLUMN "clientHash" TEXT;

-- CreateIndex
CREATE INDEX "DeviceEnrollment_clientHash_expiresAt_idx" ON "DeviceEnrollment"("clientHash", "expiresAt");
