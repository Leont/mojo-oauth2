package Mojo::OAuth2::Error;

use 5.020;
use warnings;
use experimental qw/signatures postderef lexical_subs/;

use Carp;
use Mojo::Util 'term_escape';
use overload '""' => sub ($self, @) { term_escape($self->to_string) };

sub new ($class, %options) {
	croak 'No error given' if not defined $options{error};
	return bless { %options{qw/error description uri/} }, $class;
}

for my $name (qw/error description uri/) {
	my $sub = sub($self) { return $self->{$name} };
	no strict 'refs';
	*{$name} = $sub;
}

sub is_success($self) {
	return !!0
}

sub to_string($self) {
	return $self->{description} // $self->{error};
}

sub throw($self) {
	croak term_escape($self->to_string);
}

1;

# ABSTRACT: A OAuth2 authorization error

=head1 SYNOPSIS

 my $authorization = $client->accept_authorization_response($response, $ticket);
 $authorization->throw if not $authorization->is_success;

=head1 DESCRIPTION

A OAuth2 Error represents an error response from an authorization request.

=method is_success

This always returns false.

=method to_string

This returns the description, or the error code if no description is present.

=method throw

This will throw the stringified object.

=attr error

This returns the error value.

=attr description

This returns the error description, or undef if none is defined.

=attr uri

This returns the error url, or undef if none is defined.

=begin Pod::Coverage

new

=end Pod::Coverage
