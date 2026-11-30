import mongoose from 'mongoose';

export const COMPONENT_TYPES = [
  'application', 'framework', 'library', 'container', 'platform', 'operating-system',
  'device', 'device-driver', 'firmware', 'file', 'machine-learning-model', 'data',
];

const sbomComponentSchema = new mongoose.Schema({
  image: { type: mongoose.Schema.Types.ObjectId, ref: 'ContainerImage', required: true },
  name: { type: String, required: true, maxlength: 255 },
  version: { type: String, default: '', maxlength: 255 },
  type: { type: String, enum: COMPONENT_TYPES, required: true, default: 'library' },
  purl: { type: String, default: '', maxlength: 1024 },
  supplier: { type: String, default: '', maxlength: 255 },
  licenses: { type: [{ type: String, maxlength: 255 }], default: [] },
}, { timestamps: true, versionKey: false });

sbomComponentSchema.index({ image: 1, name: 1, version: 1, purl: 1 }, { unique: true });

export const SbomComponent = mongoose.model('SbomComponent', sbomComponentSchema);
