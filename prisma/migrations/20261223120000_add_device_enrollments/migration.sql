-- AlterTable
ALTER TABLE "Device" ADD COLUMN "enrollmentId" BIGINT;

-- CreateTable
CREATE TABLE "DeviceEnrollment" (
    "id" BIGSERIAL NOT NULL,
    "deviceId" TEXT NOT NULL,
    "userCode" TEXT NOT NULL,
    "secretHash" TEXT NOT NULL,
    "status" TEXT NOT NULL DEFAULT 'pending',
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "expiresAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "DeviceEnrollment_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "DeviceEnrollment_userCode_key" ON "DeviceEnrollment"("userCode");

-- CreateIndex
CREATE INDEX "DeviceEnrollment_expiresAt_idx" ON "DeviceEnrollment"("expiresAt");

-- CreateIndex
CREATE UNIQUE INDEX "DeviceEnrollment_deviceId_secretHash_key" ON "DeviceEnrollment"("deviceId", "secretHash");

