import mongoose from 'mongoose';

const containerImageSchema = new mongoose.Schema({
  name: { type: String, required: true, trim: true, maxlength: 255 },
  tag: { type: String, required: true, trim: true, maxlength: 128 },
  uploadedAt: { type: Date, required: true, default: Date.now },
  lastScannedAt: { type: Date, required: true },
  sbomGeneratedAt: { type: Date, default: null },
  securityStatus: {
    type: String,
    enum: ['Safe', 'Vulnerable', 'Critical'],
    required: true,
    default: 'Safe',
  },
}, { timestamps: true, versionKey: false });

containerImageSchema.index({ name: 1, tag: 1 }, { unique: true });
containerImageSchema.index({ lastScannedAt: -1 });

export const ContainerImage = mongoose.model('ContainerImage', containerImageSchema);
