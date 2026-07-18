package service

type AppError struct {
	Code    int
	Message string
}

func (e AppError) Error() string { return e.Message }

func ErrNotFound(msg string) AppError   { return AppError{Code: 404, Message: msg} }
func ErrConflict(msg string) AppError   { return AppError{Code: 409, Message: msg} }
func ErrBadRequest(msg string) AppError { return AppError{Code: 400, Message: msg} }
