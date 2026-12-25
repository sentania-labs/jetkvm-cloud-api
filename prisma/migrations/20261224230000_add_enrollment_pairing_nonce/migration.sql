-- AlterTable
ALTER TABLE "DeviceEnrollment" ADD COLUMN "pairingNonceHash" TEXT;

-- CreateIndex
CREATE UNIQUE INDEX "DeviceEnrollment_pairingNonceHash_key" ON "DeviceEnrollment"("pairingNonceHash");
