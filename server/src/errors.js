export class HttpError extends Error {
  constructor(status, code, message, details) {
    super(message);
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export function errorHandler(error, req, res, next) {
  req.log.error({ err: error }, 'Request failed');
  if (res.headersSent) return next(error);

  let status = 500;
  let code = 'INTERNAL_ERROR';
  let message = 'An unexpected server error occurred.';
  let details;

  if (error instanceof HttpError) {
    ({ status, code, message, details } = error);
  } else if (error.type === 'entity.parse.failed') {
    status = 400;
    code = 'INVALID_JSON';
    message = 'Request body must be valid JSON.';
  } else if (error.type === 'entity.too.large') {
    status = 413;
    code = 'PAYLOAD_TOO_LARGE';
    message = 'Request body exceeds the 1 MB limit.';
  } else if (error.code === 11000) {
    status = 409;
    code = 'SCAN_CONFLICT';
    message = 'Another scan updated this image. Retry the request.';
  } else if (['MongoServerSelectionError', 'MongoNetworkError'].includes(error.name)) {
    status = 503;
    code = 'DATABASE_UNAVAILABLE';
    message = 'The database is unavailable. Please retry later.';
  }

  res.status(status).json({ error: { code, message, ...(details && { details }) } });
}
